# Add MFA

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Add a second factor to an app that hosts its own sign-in: authenticator-app
codes (TOTP, RFC 6238) and single-use recovery codes. `MfaService` runs
enrollment and verification over a store you own; your sign-in flow decides
when to ask for a code.

This builds on [Add login over your database](add-login.md).

## How the pieces fit

| Piece             | Who writes it | What it does                                                         |
| ----------------- | ------------- | -------------------------------------------------------------------- |
| `MfaStore`        | You           | Keeps each user's TOTP secret, replay guard and recovery-code hashes |
| `MfaService`      | The library   | Enrollment, verification, replay refusal, recovery codes, throttling |
| A pending sign-in | You           | Holds "passed the password, owes a code" between two requests        |
| Your session      | You           | Starts only after the code verifies                                  |

## Implement `MfaStore`

`MemoryMfaStore` from `udibo-oauth2-testing` is the in-memory store for
development and tests. For production, implement `MfaStore` over your
database. Three methods are the design's concurrency guards and must be
single atomic statements, never a read followed by a write:

- `activateTotp` promotes the pending secret only if it is still the one
  being confirmed, so two enrollments racing each other cannot mix.
- `advanceLastStep` stores a code's time step only if it is newer than the
  stored one (`UPDATE ... SET last_step = ? WHERE user_id = ? AND last_step < ?`),
  which is what refuses a replayed code.
- `consumeRecoveryHash` deletes one hash and answers whether it existed, so a
  recovery code works once even when two requests race.

TOTP secrets are symmetric keys: encrypt them at rest. Prove your store with
`MfaStoreContract` from `udibo-oauth2-testing` (see
[Test your integration](testing.md#check-your-own-stores)).

## Build the service

```java
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.MfaService;
import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.identity.RateLimitStore;
import java.time.Duration;

final class Mfa {
  static MfaService build(MfaStore store, RateLimitStore attempts) {
    return MfaService.builder(store)
        .rateLimiter(
            DefaultRateLimiter.builder(attempts).limit(5).window(Duration.ofMinutes(5)).build())
        .build();
  }

  private Mfa() {}
}
```

A six-digit code has a million values, so the service always throttles
guesses per user. Without `rateLimiter` it counts 10 per user per 15 minutes
in its own process memory. The limiter counts confirmation attempts and
verifications together. Use a store shared by every instance in production.

## Enroll: start, then confirm

Enrollment takes two requests. `startEnrollment` stores a pending secret and
answers what the enrollment screen shows: an `otpauth://` URI to render as a
QR code, and the secret as text for manual entry. The pending secret does
nothing until `confirmEnrollment` sees a correct code from it, which proves
the user's app has it. Confirmation activates the secret and answers the
recovery codes, which you show exactly once; only their hashes are stored.

```java
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.MfaEnrollmentConfirmation;
import com.udibo.oauth2.identity.MfaEnrollmentStart;
import com.udibo.oauth2.identity.MfaService;
import com.udibo.oauth2.identity.MfaVerification;
import com.udibo.oauth2.identity.Totp;
import com.udibo.oauth2.identity.TotpParams;
import com.udibo.oauth2.testing.MemoryMfaStore;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class EnrollmentTest {
  @Test
  void enrollsAndRefusesAReplayedCode() throws Exception {
    MfaService mfa = MfaService.builder(new MemoryMfaStore()).build();

    // Request 1: the enrollment screen.
    MfaEnrollmentStart start = mfa.startEnrollment("user-1", "Example", "ada@example.com");
    String qrCodeText = start.otpauthUri().expose();
    assertTrue(qrCodeText.startsWith("otpauth://totp/"));

    // The user's authenticator app computes this from the QR code.
    Secret code = Secret.of(Totp.generateCode(start.base32(), Instant.now(), TotpParams.DEFAULTS));

    // Request 2: the user types the code to confirm.
    MfaEnrollmentConfirmation confirmed = mfa.confirmEnrollment("user-1", code);
    assertTrue(confirmed.confirmed());
    assertEquals(10, confirmed.recoveryCodes().size());

    // The same code cannot be used twice.
    assertInstanceOf(MfaVerification.Refused.class, mfa.verify("user-1", code));
  }
}
```

`enrollmentStatus` answers `NONE`, `PENDING` or `ACTIVE`; when it is
`PENDING`, show the same QR code again rather than minting a new secret.
`startEnrollment` refuses with `MFA_ALREADY_ENROLLED` while a confirmed
secret exists: replacing one takes `disable` first, behind a fresh sign-in.

## The challenge: one gate for every sign-in path

`verify` is the whole challenge API. The work is where you call it.

**Put the gate before the session, not after it.** After the password (or a
sign-in link, a code, or an external provider) the user has passed the first
factor but is not signed in. Hold that state in a short-lived, single-use
pending sign-in, such as a sealed `HttpOnly` cookie scoped to the challenge
path with a server-side expiry, and start the session only after `verify`
succeeds. A session that exists before the code is a session an attacker can
use. `Seal` and `SealKey` in `com.udibo.oauth2.crypto` seal the cookie.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import com.udibo.oauth2.identity.MfaMethod;
import com.udibo.oauth2.identity.MfaService;
import com.udibo.oauth2.identity.MfaVerification;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

final class MfaChallenge {
  private final MfaService mfa;
  private final SealKey key;
  private final Clock clock;

  MfaChallenge(MfaService mfa, Secret cookieSecret, Clock clock) {
    this.mfa = mfa;
    this.key = SealKey.derive(cookieSecret, "mfa-pending-sign-in");
    this.clock = clock;
  }

  /** After the first factor: the value of the pending sign-in cookie. */
  String begin(String userId) {
    Instant expiresAt = clock.instant().plus(Duration.ofMinutes(5));
    String plain = expiresAt.getEpochSecond() + ":" + userId;
    return Seal.seal(key, plain.getBytes(StandardCharsets.UTF_8));
  }

  /** The challenge form's handler: the user to start a session for, or empty. */
  Optional<String> finish(String cookie, Secret code, MfaMethod method) throws Exception {
    Optional<byte[]> opened = Seal.unseal(key, cookie);
    if (opened.isEmpty()) {
      return Optional.empty();
    }
    String plain = new String(opened.get(), StandardCharsets.UTF_8);
    int colon = plain.indexOf(':');
    long expiresAt = Long.parseLong(plain.substring(0, colon));
    String userId = plain.substring(colon + 1);
    if (expiresAt < clock.instant().getEpochSecond()) {
      return Optional.empty();
    }
    // Look the user up again here: an account disabled since the first factor must not finish
    // signing in.
    return switch (mfa.verify(userId, code, method)) {
      case MfaVerification.TotpAccepted totp -> Optional.of(userId);
      case MfaVerification.RecoveryAccepted recovery -> Optional.of(userId);
      case MfaVerification.Refused refused -> Optional.empty();
    };
  }
}
```

Clear the pending cookie when the challenge succeeds, and protect the form
with the same CSRF defense as your other forms.

**Send every sign-in method through the same gate.** Password sign-in, email
codes and links, passkeys used as a first factor and external providers all
end with "this is user X". Each must ask `mfa.isEnrolled(userId)` before it
starts a session. A second factor that only the password form enforces is one
an attacker routes around with "email me a link". With `IdentityRoutes`, put
the check in `onAuthenticated`.

## TOTP versus recovery codes

`verify(userId, code)` tries the code as TOTP first, then as a recovery code.
When your form knows which one the user is entering, say so with the
`MfaMethod` argument: `MfaMethod.TOTP` on the authenticator field means a
mistyped entry can never burn a recovery code, and the "use a recovery code"
screen passes `MfaMethod.RECOVERY`.

A recovery code works once. `MfaVerification.RecoveryAccepted` reports
`remainingRecoveryCodes`; when it runs low, suggest a new set.
`regenerateRecoveryCodes` replaces the whole set, so every earlier code stops
working.
