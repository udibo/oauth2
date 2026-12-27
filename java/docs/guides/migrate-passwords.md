# Migrate existing passwords

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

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

Every built-in verifier ships in `udibo-oauth2-identity`; bcrypt, argon2 and
scrypt run on Bouncy Castle, which the artifact already depends on.

| Format | Verifier |
| --- | --- |
| PBKDF2 (Django `pbkdf2_sha256$`, PHC `$pbkdf2-sha256$i=`, passlib `$pbkdf2-sha256$`, and SHA-1/SHA-512 variants) | `Pbkdf2Verifier` |
| bcrypt (`$2a$`, `$2b$`, `$2y$`) | `BcryptVerifier` |
| argon2 (`$argon2id$`, `$argon2i$`, `$argon2d$`) | `Argon2Verifier` |
| scrypt (`$scrypt$`) | `ScryptVerifier` |
| Anything else | your `LegacyPasswordVerifier` |

The built-in verifiers refuse hashes whose cost is beyond a ceiling
(`BcryptVerifier.builder().maxCost(...)`, `Argon2Verifier.builder()
.maxMemoryKib(...)` and friends), so a planted hash cannot make one sign-in
burn seconds of CPU or gigabytes of memory. At most four checks per verifier
run at once (`maxConcurrent`); one past the limit throws
`PasswordNotCheckedException` and does not count as a failed attempt. A check
runs on the thread that calls `signIn`; the library starts no threads of its
own.

## Wire it up

Two store methods read and clear the legacy column. The store from
[Add login](add-login.md) answers "no legacy hash"; give them real bodies.
Its `replaceCredential` already honors the `ReplaceCredentialBinding`: when
there is no native credential, it writes only if the legacy column still holds
exactly the bound hash, in the same statement, and clears it.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Optional;
import javax.sql.DataSource;

/** The legacy-column half of a JDBC store; the rest is the store from Add login. */
abstract class MigratingUsers<U extends IdentityUser> implements IdentityUserStore<U> {
  private final DataSource db;

  MigratingUsers(DataSource db) {
    this.db = db;
  }

  @Override
  public Optional<Secret> getLegacyCredential(String userId) throws Exception {
    try (Connection c = db.getConnection();
        PreparedStatement s = c.prepareStatement("SELECT legacy_hash FROM users WHERE id = ?")) {
      s.setString(1, userId);
      try (ResultSet r = s.executeQuery()) {
        return r.next() ? Optional.ofNullable(Secret.ofNullable(r.getString(1))) : Optional.empty();
      }
    }
  }

  @Override
  public void clearLegacyCredential(String userId) throws Exception {
    try (Connection c = db.getConnection();
        PreparedStatement s =
            c.prepareStatement("UPDATE users SET legacy_hash = NULL WHERE id = ?")) {
      s.setString(1, userId);
      s.executeUpdate();
    }
  }
}
```

Then list the verifiers for the formats in your export:

```java
import com.udibo.oauth2.identity.BcryptVerifier;
import com.udibo.oauth2.identity.IdentityEvent;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.Pbkdf2Verifier;
import java.util.List;

final class Identity {
  static <U extends IdentityUser> IdentityService<U> build(IdentityUserStore<U> users) {
    return IdentityService.builder(users)
        .legacyVerifiers(List.of(new Pbkdf2Verifier(), new BcryptVerifier()))
        .onEvent(
            event -> {
              if (event instanceof IdentityEvent.PasswordUpgraded upgraded) {
                System.Logger log = System.getLogger("identity");
                log.log(System.Logger.Level.INFO, "upgraded from {0}", upgraded.verifierId());
              }
            })
        .build();
  }

  private Identity() {}
}
```

An imported Django user with the hash
`pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=`
and no native credential now signs in with `identity.signIn("ada@example.com",
Secret.of("correct horse battery staple"))`. The legacy hash is gone
afterwards, and the next sign-in uses the native credential.

The first verifier whose `canVerify` recognizes a hash checks it, so the
order only matters for your own verifiers with overlapping formats. Each
upgrade emits a `password.upgraded` event (`IdentityEvent.PasswordUpgraded`)
naming the verifier's `id`, which is how you track progress.

## Bring your own verifier

For a format the library doesn't have, implement `LegacyPasswordVerifier`:
`id` names the format, `canVerify` cheaply recognizes its strings (never
throw on malformed input), and `verify` checks the password in constant time.
`PhcHash.parse` reads strings in the PHC format
(`$id$param=value,...$salt$hash`).

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.LegacyPasswordVerifier;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** The old system's salted SHA-256: {@code sha256$<salt>$<hex digest>}. */
final class OldSha256 implements LegacyPasswordVerifier {
  @Override
  public String id() {
    return "old-sha256";
  }

  @Override
  public boolean canVerify(Secret phc) {
    String value = phc.expose();
    return value.startsWith("sha256$") && value.chars().filter(c -> c == '$').count() == 2;
  }

  @Override
  public boolean verify(Secret password, Secret phc) throws NoSuchAlgorithmException {
    String[] parts = phc.expose().split("\\$", 3);
    if (parts.length != 3) {
      return false;
    }
    byte[] digest =
        MessageDigest.getInstance("SHA-256")
            .digest((parts[1] + password.expose()).getBytes(StandardCharsets.UTF_8));
    return Crypto.timingSafeEqual(HexFormat.of().formatHex(digest), parts[2]);
  }
}
```

Only throw `PasswordNotCheckedException` when the password never left your
process, such as a remote checker whose circuit breaker is open: the sign-in
then fails without counting toward lockout. Once another system has seen the
password, report its answer, and treat a timeout as a wrong password. Any
other exception from `verify` reads as a wrong password and is logged without
its message.

## Bulk-import your users

Treat the export as password material: every hash is an offline-crackable
copy of a real password. Move it over an encrypted channel, keep it out of
logs and object storage, delete it once the import lands, and lock down any
endpoint that writes the legacy column, since whoever can write it can set a
hash they know for any account.

The import is your own insert: each user with their email, whether it was
verified, no native credential, and the old hash in the legacy column.
Before the cutover, check that your verifiers accept the exported hashes
against a test account whose password you know:

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.BcryptVerifier;
import com.udibo.oauth2.identity.LegacyPasswords;
import com.udibo.oauth2.identity.PasswordNotCheckedException;
import com.udibo.oauth2.identity.Pbkdf2Verifier;
import java.util.List;

final class CheckExport {
  static boolean accepts(Secret password, Secret exportedHash)
      throws PasswordNotCheckedException, InterruptedException {
    return LegacyPasswords.verify(
        List.of(new Pbkdf2Verifier(), new BcryptVerifier()), password, exportedHash);
  }

  private CheckExport() {}
}
```

## Users with no hash to import

When the old system cannot export hashes but can still check a password, set
`resolveUnknownIdentifier` on the builder. When a sign-in names an identifier
your store doesn't know, the service asks your `UnknownIdentifierResolver` to
check the password against the old system and create the account. The service
then confirms that `findByIdentifier` finds the account it returned and that
the account's stored credential accepts the password, so a resolver can never
sign anyone into an account the password doesn't open. It runs only after the
sign-in throttle admits the attempt.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordIdentityService;
import java.util.Map;

final class LazyMigration {
  /** The system users are moving from, which can still check a password. */
  interface OldSystem {
    boolean checkPassword(String email, Secret password) throws Exception;
  }

  static <U extends IdentityUser> IdentityService<U> build(
      IdentityUserStore<U> users, OldSystem old) {
    PasswordIdentityService hasher = new PasswordIdentityService();
    return IdentityService.builder(users)
        .resolveUnknownIdentifier(
            (email, password) ->
                old.checkPassword(email, password)
                    ? users.create(Map.of("email", email), hasher.hash(password))
                    : null)
        .build();
  }

  private LazyMigration() {}
}
```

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

Identity already uses Bouncy Castle for Argon2 because the JDK does not provide it.

The examples below assume 600,000 iterations. For a different budget,
set `withIterations` on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `MixedPasswordHasher.writeArgon2id()`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `MixedPasswordHasher.migrateFromArgon2id()`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
