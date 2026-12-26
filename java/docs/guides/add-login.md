# Add login over your database

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

When you host your own authorization server, its `/authorize` endpoint needs
somewhere for users to sign in. `udibo-oauth2-identity` supplies that flow:
sign-up, password sign-in, password reset, email verification and account
unlock, over a user table you already have. You keep your users, your pages
and your sessions.

This guide builds the password flows. To give someone a second way to
reach the same account, choose what the sign-in page should ask them to do.

| User action | What to check before starting the session |
| --- | --- |
| [Sign in with a passkey](add-passkeys.md#register-and-sign-in) | Finish the ceremony started in this browser and use the account identified by the credential. |
| [Open a sign-in link or enter an email code](passwordless.md#which-one-and-when) | Bind the link to the requesting browser. For someone reading mail on another device, offer a code they can enter in the original browser. |
| [Sign in with an external provider](social-sign-in.md#resolve-the-profile-to-an-account) | Look up the provider and subject together. An email address alone cannot identify the account. |

MFA and imported password hashes can also use the same service.

Add `com.udibo:udibo-oauth2-identity`, and `com.udibo:udibo-oauth2-servlet`
for the routes.

## How the pieces fit

| Piece                         | Who writes it | What it does                                                          |
| ----------------------------- | ------------- | --------------------------------------------------------------------- |
| `IdentityUserStore`           | You           | Reads and writes users and password credentials in your database      |
| `IdentityService`             | The library   | Runs each flow: hashing, timing, throttling, single-use links, events |
| `TokenFlowService`            | The library   | Mints the single-use reset and verification links, stored hashed      |
| `DeliveryHooks`               | You           | Sends the links: SMTP, SES, or whatever you use                       |
| `IdentityRoutes`, `IdentityServlet` | The library | Optional routes for the password flows                         |
| Your session                  | You           | Starts after a successful sign-in; the library never sets cookies     |
| `UserAuthenticator`           | You           | Tells `/authorize` who is signed in, from your session                |

The service never decides how you keep a session. A successful sign-in
returns your user, and your code signs them in however your app already does.

## Implement `IdentityUserStore` over your database

The store is the one piece with real obligations. Each method's Javadoc says
exactly what it must guarantee; the three that matter most are:

- `replaceCredential` is a compare-and-set. Sign-in uses it to rehash a
  password under a newer work factor without overwriting a reset that
  happened at the same moment, so compare and write in one statement.
- `resetCredential` replaces the credential, drops any imported hash and
  revokes the user's sessions in one transaction, and answers how many
  sessions it revoked.
- `markEmailVerified` updates only while the address still matches, so a
  link mailed to an old address cannot verify a new one.

Normalize emails and usernames the same way when you write and when you look
up. Validate the sign-up form's own fields before calling the service; the
store answers only `IdentityErrorCode.IDENTIFIER_TAKEN` or a failure. This
store keeps users in a JDBC table
`users(id, email, email_verified, hash, salt, hash_alg, hash_iterations, legacy_hash)`
and sessions in `sessions(user_id, ...)`:

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.PasswordHashParams;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Types;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;
import org.jspecify.annotations.Nullable;

public final class SqlUsers implements IdentityUserStore<SqlUsers.AppUser> {
  public record AppUser(String id, String email) implements IdentityUser {}

  private final DataSource db;

  public SqlUsers(DataSource db) {
    this.db = db;
  }

  static String normalize(String email) {
    return email.strip().toLowerCase(Locale.ROOT);
  }

  @Override
  public AppUser create(Map<String, Object> profile, PasswordCredential credential)
      throws Exception {
    // Your sign-up handler validated the form before calling the service.
    if (!(profile.get("email") instanceof String raw)) {
      throw new IllegalArgumentException("email is required");
    }
    AppUser user = new AppUser(UUID.randomUUID().toString(), normalize(raw));
    try (Connection c = db.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "INSERT INTO users (id, email, email_verified, hash, salt, hash_alg,"
                    + " hash_iterations) VALUES (?, ?, FALSE, ?, ?, ?, ?)")) {
      s.setString(1, user.id());
      s.setString(2, user.email());
      bind(s, 3, credential);
      s.executeUpdate();
    } catch (SQLIntegrityConstraintViolationException taken) {
      throw new IdentityException(IdentityErrorCode.IDENTIFIER_TAKEN);
    }
    return user;
  }

  @Override
  public Optional<AppUser> findByIdentifier(String identifier) throws Exception {
    return findByEmail(identifier);
  }

  @Override
  public Optional<AppUser> findByEmail(String email) throws Exception {
    try (Connection c = db.getConnection();
        PreparedStatement s = c.prepareStatement("SELECT id, email FROM users WHERE email = ?")) {
      s.setString(1, normalize(email));
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(new AppUser(r.getString(1), r.getString(2)))
            : Optional.empty();
      }
    }
  }

  @Override
  public Optional<String> emailOf(AppUser user) {
    return Optional.of(user.email());
  }

  @Override
  public Optional<PasswordCredential> getCredential(String userId) throws Exception {
    try (Connection c = db.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "SELECT hash, salt, hash_alg, hash_iterations FROM users WHERE id = ?")) {
      s.setString(1, userId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next() || r.getString(1) == null) {
          return Optional.empty();
        }
        String alg = r.getString(3);
        PasswordHashParams params = alg == null ? null : new PasswordHashParams(alg, r.getInt(4));
        return Optional.of(
            new PasswordCredential(Secret.of(r.getString(1)), Secret.of(r.getString(2)), params));
      }
    }
  }

  @Override
  public void setCredential(String userId, PasswordCredential credential) throws Exception {
    try (Connection c = db.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "UPDATE users SET hash = ?, salt = ?, hash_alg = ?, hash_iterations = ?"
                    + " WHERE id = ?")) {
      bind(s, 1, credential);
      s.setString(5, userId);
      s.executeUpdate();
    }
  }

  @Override
  public int resetCredential(String userId, PasswordCredential credential) throws Exception {
    try (Connection c = db.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement update =
              c.prepareStatement(
                  "UPDATE users SET hash = ?, salt = ?, hash_alg = ?, hash_iterations = ?,"
                      + " legacy_hash = NULL WHERE id = ?");
          PreparedStatement revoke = c.prepareStatement("DELETE FROM sessions WHERE user_id = ?")) {
        bind(update, 1, credential);
        update.setString(5, userId);
        update.executeUpdate();
        revoke.setString(1, userId);
        int revoked = revoke.executeUpdate();
        c.commit();
        return revoked;
      } catch (SQLException e) {
        c.rollback();
        throw e;
      }
    }
  }

  @Override
  public boolean replaceCredential(
      String userId,
      @Nullable PasswordCredential expected,
      PasswordCredential credential,
      @Nullable ReplaceCredentialBinding binding)
      throws Exception {
    String set =
        "UPDATE users SET hash = ?, salt = ?, hash_alg = ?, hash_iterations = ?, legacy_hash = NULL";
    String sql =
        expected == null
            ? set + " WHERE id = ? AND hash IS NULL AND legacy_hash = ?"
            : set + " WHERE id = ? AND hash = ? AND salt = ?";
    try (Connection c = db.getConnection();
        PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, 1, credential);
      s.setString(5, userId);
      if (expected == null) {
        if (binding == null) {
          return false;
        }
        s.setString(6, binding.legacyCredential().expose());
      } else {
        s.setString(6, expected.hash().expose());
        s.setString(7, expected.salt().expose());
      }
      return s.executeUpdate() == 1;
    }
  }

  @Override
  public void markEmailVerified(String userId, @Nullable String email) throws Exception {
    String sql =
        email == null
            ? "UPDATE users SET email_verified = TRUE WHERE id = ?"
            : "UPDATE users SET email_verified = TRUE WHERE id = ? AND email = ?";
    try (Connection c = db.getConnection();
        PreparedStatement s = c.prepareStatement(sql)) {
      s.setString(1, userId);
      if (email != null) {
        s.setString(2, normalize(email));
      }
      s.executeUpdate();
    }
  }

  @Override
  public Optional<Secret> getLegacyCredential(String userId) {
    return Optional.empty(); // See the password migration support for imported hashes.
  }

  @Override
  public void clearLegacyCredential(String userId) {}

  private static void bind(PreparedStatement s, int first, PasswordCredential credential)
      throws SQLException {
    s.setString(first, credential.hash().expose());
    s.setString(first + 1, credential.salt().expose());
    PasswordHashParams params = credential.params();
    if (params == null) {
      s.setNull(first + 2, Types.VARCHAR);
      s.setNull(first + 3, Types.INTEGER);
    } else {
      s.setString(first + 2, params.algorithm());
      s.setInt(first + 3, params.iterations());
    }
  }
}
```

Check the store with `IdentityUserStoreContract` from `udibo-oauth2-testing`
against a test database; it covers the compare-and-set and the reset
transaction under concurrent callers.

## Build the service

`IdentityService.builder` takes your store. Every failed sign-in is held to a
floor (250 ms by default) so a wrong password and an unknown account take
the same time.

```java
import com.udibo.oauth2.identity.DeliveryHook;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordPolicy;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenFlowStore;

final class Identity {
  static <U extends IdentityUser> IdentityService<U> build(
      IdentityUserStore<U> users, TokenFlowStore links, DeliveryHook mailer) {
    return IdentityService.builder(users)
        .tokens(new TokenFlowService(links))
        .delivery(
            DeliveryHooks.builder()
                .sendPasswordReset(mailer)
                .sendEmailVerification(mailer)
                .sendAccountUnlock(mailer)
                .build())
        .baseUrl("https://auth.example.com")
        .passwordPolicy(PasswordPolicy.builder().minLength(12).build())
        .build();
  }

  private Identity() {}
}
```

A `DeliveryHook` receives a `DeliveryMessage`: the recipient, the
ready-to-use `url` (already carrying the token) and when it expires. Hand it
to your mailer.

`baseUrl` is where links point: a reset link is
`https://auth.example.com/reset-password?token=...`, and the other flows use
`/verify-email` and `/unlock-account` (`DeliveryUrls` names these paths).
Your pages at those paths read the token and call the service.

`TokenFlowService` stores only a SHA-256 of each link's token, so a leaked
table cannot be replayed. `MemoryTokenFlowStore` from `udibo-oauth2-testing`
fits tests; implement `TokenFlowStore` over your database for production and
check it with `TokenFlowStoreContract`.

## Sign up, sign in and reset

The service methods are the API; the routes in the next section only call
them.

- `signUp(password, profile)` checks the password policy, hashes the
  password, and calls your store's `create`.
- `signIn(identifier, password)` answers the user, or empty for a wrong
  password, an unknown identifier or a locked account, all held to the same
  floor.
- `requestPasswordReset(email)` and `resetPassword(token, password)`: the
  reset spends the link before it changes the password, voids outstanding
  sign-in links and codes, revokes the user's sessions and clears any
  lockout. It answers the user's id, or empty for an unknown, expired or
  spent link.
- `requestEmailVerification(userId, email)` and
  `verifyEmail(token, sessionUserId)`, which answers a `VerifyEmailResult`:
  `Success`, `Expired`, `Invalid`, `SignInRequired` or `WrongAccount`.

A request for a reset or unlock link returns normally whether or not the
address has an account, and a failed send is reported only through events,
so neither reveals who has an account.

Failures are `IdentityException`s with a stable `code()` (`WEAK_PASSWORD`,
`IDENTIFIER_TAKEN`, `RATE_LIMITED`, ...) whose `value()` is the shared
string and whose `status()` is the HTTP status it is conventionally answered
with, so a front end can switch on the code.

## Serve the routes

`IdentityRoutes` answers the five password routes as `POST` endpoints:
`/signup`, `/signin`, `/password/reset-request`, `/password/reset` and
`/email/verify`. Bodies are JSON or forms; answers are `{"ok":true}` or
`{"error": code}`. Starting the session stays in your `onAuthenticated` hook,
and the routes refuse requests a browser reports as cross-site.
`IdentityServlet` serves them.

```java
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.identity.IdentityPaths;
import com.udibo.oauth2.identity.IdentityRoutes;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.servlet.IdentityServlet;
import jakarta.servlet.ServletContext;

final class AuthRoutes {
  static <U extends IdentityUser> void register(ServletContext context, IdentityService<U> identity) {
    IdentityRoutes<U> routes =
        IdentityRoutes.builder(identity)
            .paths(IdentityPaths.DEFAULTS.under("/auth"))
            .onAuthenticated(
                (request, user, action) -> {
                  // Start your session for the user here, then send them on, back to the
                  // authorize URL when the sign-in started there.
                  return HttpResponse.of(303, HttpHeaders.of("Location", "/"), new byte[0]);
                })
            .sessionUserId(request -> null) // The signed-in user's id, for /email/verify.
            .build();
    context
        .addServlet("identity", new IdentityServlet(routes))
        .addMapping(IdentityServlet.urlPatterns(routes).toArray(String[]::new));
  }

  private AuthRoutes() {}
}
```

Rotate the session id when a user signs in, and end their other sessions when
they change their password: implement `RevocableSessionService` over your
session store and pass it with `sessions(...)` on the builder.
`IdentitySessions` also has the step-up check for asking for a recent sign-in
before a sensitive action.

## Connect it to `/authorize`

The authorization server asks your `UserAuthenticator` who is signed in.
Read your session there; when nobody is, redirect to your sign-in page with
the authorize URL as `return_to`, and after sign-in send the browser back to
it (check it with `ReturnTo.safe` first).
[Host an authorization server](host-an-authorization-server.md#sign-users-in-for-authorize)
has the hook. Answer `SignedIn.withAuthentication(context, true)` when the
user signed in for this request, so the server can honor `prompt=login` and
`max_age`.

## Slow down guessing

Four layers protect sign-in, and each plugs into the builder. None is on by
default: a service built without `rateLimiter(...)` (or `rateLimiters(...)`
with `signIn`) and `lockout(...)` puts no limit on password guesses. Configure
both before sign-in is reachable from the internet.

```java
import com.udibo.oauth2.identity.BreachedPasswordValidator;
import com.udibo.oauth2.identity.DefaultAccountLockout;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.LockoutStore;
import com.udibo.oauth2.identity.PasswordPolicy;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimitStore;
import java.time.Duration;

final class Guarded {
  static <U extends IdentityUser> IdentityService.Builder<U> guard(
      IdentityService.Builder<U> builder, RateLimitStore attempts, LockoutStore lockouts) {
    return builder
        // Refuse passwords seen in breaches. Only five characters of the password's SHA-1
        // leave the process.
        .passwordPolicy(
            PasswordPolicy.builder()
                .minLength(12)
                .validator(BreachedPasswordValidator.create())
                .build())
        // At most ten sign-in attempts per identifier per fifteen minutes.
        .rateLimiter(
            DefaultRateLimiter.builder(attempts).limit(10).window(Duration.ofMinutes(15)).build())
        // Lock an account for fifteen minutes after five wrong passwords.
        .lockout(
            DefaultAccountLockout.builder(lockouts)
                .maxAttempts(5)
                .lockDuration(Duration.ofMinutes(15))
                .build())
        // Watch the events before refusing anyone.
        .protectionMode(ProtectionMode.LOG_ONLY);
  }

  private Guarded() {}
}
```

- **Rate limits** count attempts per identifier and fail with
  `RATE_LIMITED` and a retry delay. `rateLimiters` sets a separate limiter per
  flow (sign in, reset, verification, unlock, links, codes).
- **Lockout** counts wrong passwords per account. A locked account answers
  like a wrong password. With `sendAccountUnlock` set, the user gets an
  unlock link (`requestAccountUnlock`, `unlockAccount`); a password reset
  also clears the lockout.
- **`ProtectionMode.LOG_ONLY`** lets attempts through and emits the events,
  so you can see what the thresholds would catch before you enforce them.
- **CAPTCHA** belongs at the route, before the service runs: implement
  `CaptchaProvider` for Turnstile, hCaptcha or reCAPTCHA and check it in
  your handler. It never replaces the layers above.

Use stores shared by every instance (Redis or your database) for the rate
limit and lockout counters in production; `MemoryRateLimitStore` and
`MemoryLockoutStore` count per process.

## Watch it: events

Pass an `IdentityEventHook` with `onEvent(...)` to receive an
`IdentityEvent` after each significant step: sign-up, sign-in failures with
their reason, lockouts, resets, sent and failed deliveries. Send them to your
audit log or metrics. Events never carry passwords or tokens.

## Before going live

- Replace every memory store (token flow, rate limit, lockout) with one
  shared by all instances, and run each one's contract suite.
- Keep the failed-sign-in floor; replace the `sleeper` only in tests.
- Serve every page over HTTPS, and set your session cookie `Secure`,
  `HttpOnly` and `SameSite=Lax` or stricter.
- Turn `protectionMode` back to `ENFORCE` once the thresholds look right.
- Read the [deployment checklist](../../../docs/hardening-checklist.md).
