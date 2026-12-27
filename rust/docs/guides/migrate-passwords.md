# Migrate existing passwords

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

Moving users from another system usually means moving password hashes you
cannot reverse. Forcing everyone to reset their password loses users, so the
identity service signs them in with their old hash instead and quietly
replaces it with its own on the way. Nobody notices the move.

This builds on [Add login over your database](add-login.md).

## The model: upgrade on sign-in

1. Import each user with their old hash in a separate column (the "legacy
   credential") and no native credential.
2. At sign-in, a user with no native credential has their password checked
   against the legacy hash by the verifier for its format.
3. On a match, the service hashes the password the native way, stores it, and
   clears the legacy hash, all in one compare-and-set. From then on the user
   is like any other.

A user who never signs in again keeps the legacy hash. After a cutoff you can
send the remaining ones a password-reset link and drop the column.

## Which formats are built in

| Format | Verifier | Feature |
| --- | --- | --- |
| PBKDF2 (Django `pbkdf2_sha256$`, PHC `$pbkdf2-sha256$i=`, passlib `$pbkdf2-sha256$`, and SHA-1/SHA-512 variants) | `Pbkdf2Verifier` | always |
| bcrypt (`$2a$`, `$2b$`, `$2y$`) | `BcryptVerifier` | `bcrypt` |
| argon2 (`$argon2id$`, `$argon2i$`, `$argon2d$`) | `Argon2Verifier` | `argon2` |
| scrypt (`$scrypt$`) | `ScryptVerifier` | `scrypt` |
| Anything else | your `LegacyPasswordVerifier` | |

```toml
[dependencies]
udibo-oauth2-identity = { version = "0.13", features = ["bcrypt"] }
udibo-oauth2 = { version = "0.13", features = ["authorization"] }
udibo-oauth2-axum = { version = "0.13", features = ["identity"] }

[dev-dependencies]
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The built-in verifiers refuse hashes whose cost is beyond a ceiling
(`with_max_cost`, `with_max_memory_kib` and friends), so a planted hash cannot
make one sign-in burn seconds of CPU or gigabytes of memory.
At most four checks per verifier run at once (`with_max_concurrent`); one
past the limit is reported as `not_checked` and does not count as a failed
attempt. Each check runs on the task that awaits it, so on a multi-threaded
runtime wrap the verifier in your own `LegacyPasswordVerifier` that calls it
inside `spawn_blocking`.

## Wire it up

Two store methods read and clear the legacy column; both default to "no
legacy hash", so add them to your `IdentityUserStore`. `replace_credential`
must also honor its `ReplaceCredentialBinding`: when `binding.legacy_credential`
is set, write only if the legacy column still holds exactly that value, in the
same statement. Then list the verifiers for the formats in your export:

```rust
# use std::borrow::Cow;
# use std::collections::HashMap;
# use std::sync::{Arc, Mutex};
# use udibo_oauth2::models::User;
# use udibo_oauth2::services::async_trait;
# use udibo_oauth2_identity::error::IdentityError;
# use udibo_oauth2_identity::password::PasswordCredential;
# use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};
# #[derive(Clone, Debug)] pub struct AppUser { pub id: String }
# impl User for AppUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Default)]
# struct Row { credential: Option<PasswordCredential>, legacy: Option<String> }
# #[derive(Default)] pub struct Users(Mutex<HashMap<String, Row>>);
# impl Users {
#     fn import(&self, email: &str, legacy: &str) {
#         self.0.lock().unwrap().insert(email.to_owned(), Row { credential: None, legacy: Some(legacy.to_owned()) });
#     }
#     fn has_legacy(&self, email: &str) -> bool { self.0.lock().unwrap()[email].legacy.is_some() }
# }
#[async_trait]
impl IdentityUserStore for Users {
#     type User = AppUser;
#     type Profile = String;
#     async fn create(&self, _: String, _: PasswordCredential) -> Result<AppUser, IdentityError> { unimplemented!() }
#     async fn find_by_identifier(&self, identifier: &str) -> Result<Option<AppUser>, IdentityError> { self.find_by_email(identifier).await }
#     async fn find_by_email(&self, email: &str) -> Result<Option<AppUser>, IdentityError> { Ok(self.0.lock().unwrap().contains_key(email).then(|| AppUser { id: email.to_owned() })) }
#     async fn email_of(&self, user: &AppUser) -> Result<Option<String>, IdentityError> { Ok(Some(user.id.clone())) }
#     async fn get_credential(&self, id: &str) -> Result<Option<PasswordCredential>, IdentityError> { Ok(self.0.lock().unwrap().get(id).and_then(|row| row.credential.clone())) }
#     async fn set_credential(&self, id: &str, credential: PasswordCredential) -> Result<(), IdentityError> { if let Some(row) = self.0.lock().unwrap().get_mut(id) { row.credential = Some(credential); } Ok(()) }
#     async fn reset_credential(&self, id: &str, credential: PasswordCredential) -> Result<u64, IdentityError> {
#         if let Some(row) = self.0.lock().unwrap().get_mut(id) { row.credential = Some(credential); row.legacy = None; }
#         Ok(0)
#     }
#     async fn mark_email_verified(&self, _: &str, _: Option<&str>) -> Result<(), IdentityError> { Ok(()) }
    // ...the methods from Add login, with replace_credential checking the binding:
    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        // UPDATE users SET credential = $3, legacy_credential = NULL
        // WHERE id = $1 AND credential IS NOT DISTINCT FROM $2
        //   AND legacy_credential IS NOT DISTINCT FROM $4
        let mut rows = self.0.lock().map_err(|error| IdentityError::unexpected(error.to_string()))?;
        let Some(row) = rows.get_mut(user_id) else { return Ok(false) };
        if row.credential.as_ref() != expected
            || binding.legacy_credential.as_ref().is_some_and(|bound| row.legacy.as_ref() != Some(bound))
        {
            return Ok(false);
        }
        row.credential = Some(credential);
        if binding.legacy_credential.is_some() {
            row.legacy = None;
        }
        Ok(true)
    }

    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        let rows = self.0.lock().map_err(|error| IdentityError::unexpected(error.to_string()))?;
        Ok(rows.get(user_id).and_then(|row| row.legacy.clone()))
    }

    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        let mut rows = self.0.lock().map_err(|error| IdentityError::unexpected(error.to_string()))?;
        if let Some(row) = rows.get_mut(user_id) {
            row.legacy = None;
        }
        Ok(())
    }
}

use udibo_oauth2_identity::migration::{BcryptVerifier, LegacyPasswordVerifier, Pbkdf2Verifier};
use udibo_oauth2_identity::service::IdentityService;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let users = Arc::new(Users::default());
// An imported Django user: a legacy hash and no native credential.
users.import(
    "ada@example.com",
    "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
);

let verifiers: Vec<Arc<dyn LegacyPasswordVerifier>> =
    vec![Arc::new(Pbkdf2Verifier::new()), Arc::new(BcryptVerifier::new())];
let identity = IdentityService::builder(users.clone(), udibo_oauth2_axum::identity::tokio_sleep())
    .legacy_verifiers(verifiers)
    .build()?;

let user = identity.sign_in("ada@example.com", "correct horse battery staple").await?;
assert!(user.is_some());
// The legacy hash is gone; the next sign-in uses the native credential.
assert!(!users.has_legacy("ada@example.com"));
# Ok(())
# }
```

The first verifier whose `can_verify` recognizes a hash checks it, so the
order only matters for your own verifiers with overlapping formats. Each
upgrade emits a `password.upgraded` event naming the verifier's `id`, which is
how you track progress.

## Bring your own verifier

For a format the crate doesn't have, implement `LegacyPasswordVerifier`:
`id` names the format, `can_verify` cheaply recognizes its strings (never
panic on malformed input), and `verify` checks the password in constant time.
`parse_phc` reads strings in the PHC format
(`$id$param=value,...$salt$hash`).

```rust
use udibo_oauth2::crypto::{HashAlgorithm, digest, timing_safe_equal_string};
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::migration::{LegacyPasswordVerifier, PasswordNotCheckedError};

/// The old system's salted SHA-256: `sha256$<salt>$<hex digest>`.
struct OldSha256;

#[async_trait]
impl LegacyPasswordVerifier for OldSha256 {
    fn id(&self) -> &str {
        "old-sha256"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("sha256$") && phc.matches('$').count() == 2
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        let mut parts = phc.splitn(3, '$').skip(1);
        let (Some(salt), Some(expected)) = (parts.next(), parts.next()) else { return Ok(false) };
        let computed = digest(HashAlgorithm::Sha256, format!("{salt}{password}").as_bytes());
        let computed: String = computed.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(timing_safe_equal_string(&computed, expected))
    }
}
# let _ = OldSha256;
```

Only answer `Err(PasswordNotCheckedError)` when the password never left your
process, such as a remote checker whose circuit breaker is open: the sign-in
then fails without counting toward lockout. Once another system has seen the
password, report its answer, and treat a timeout as a wrong password.

## Bulk-import your users

Treat the export as password material: every hash is an offline-crackable
copy of a real password. Move it over an encrypted channel, keep it out of
logs and object storage, delete it once the import lands, and lock down any
endpoint that writes the legacy column, since whoever can write it can set a
hash they know for any account.

The import is your own insert: each user with their email, whether it was
verified, no native credential, and the old hash in the legacy column.
Before the cutover, check that your verifiers accept the exported hashes with
`verify_legacy_password` against a test account whose password you know.

## Users with no hash to import

When the old system cannot export hashes but can still check a password, set
`unknown_identifier_resolver` on the builder. When a sign-in names an
identifier your store doesn't know, the service asks your
`UnknownIdentifierResolver` to check the password against the old system and
create the account. The service then confirms that `find_by_identifier` finds
the account it returned and that the account's stored credential accepts the
password, so a resolver can never sign anyone into an account the password
doesn't open. It runs only after the sign-in throttle admits the attempt.

## Watch the migration

The `password.upgraded` event counts upgrades per format. When the count of
rows with a legacy hash stops falling, the users left are the ones who will
need a reset link.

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

Enable the optional argon2 feature for RustCrypto. It adds memory-hard derivation without choosing an async runtime. Use a blocking worker.

The examples below assume 600,000 iterations. For a different budget,
set `with_iterations` on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `MixedPasswordHasher::write_argon2id()`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `MixedPasswordHasher::migrate_from_argon2id()`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
