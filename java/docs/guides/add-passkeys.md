# Add passkeys

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Passkeys (WebAuthn) let users sign in with a key their device holds,
unlocked by a fingerprint, face or PIN. They cannot be phished: the browser
signs only for the site the passkey was made for. `PasskeyService` runs the
registration and sign-in ceremonies over stores you own, and leaves sessions
and account policy to you.

This builds on [Add login over your database](add-login.md). Passkeys work as
the only sign-in, beside a password, or as a second factor.

## What the library decides for you

- Every passkey is discoverable, so the browser can offer it without a
  username first.
- Attestation is never requested. A statement an authenticator volunteers is
  ignored; you cannot learn the device make, and you don't need it.
- User verification (PIN or biometric) is asked for and reported, but not
  required, so a security key without a PIN still works as a second factor.
  `userVerification(PasskeyUserVerification.REQUIRED)` refuses one that did
  not verify the user; use it when a passkey is the only factor.
- Each challenge is single use and expires after five minutes.
- At most 25 passkeys per user (`maxPasskeysPerUser`).

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| `PasskeyRelyingParty`   | You           | Your RP ID and the origins a response may come from                 |
| `PasskeyStore`          | You           | Keeps each user's passkeys                                          |
| `PasskeyChallengeStore` | You           | Holds each ceremony's challenge until it finishes                   |
| `PasskeyService`        | The library   | Builds the browser options, verifies responses, records each use    |
| Browser code            | You           | Calls `navigator.credentials.create()` and `.get()` with the options |

## Choose the relying party

The RP ID is the host your passkeys are bound to, such as `example.com` or
`login.example.com`. It is permanent: changing it orphans every passkey.
Configure it, never read it from a request's `Host` header. List every
origin your sign-in pages run on; a response from any other origin is
refused, and that check is what stops phishing.

```java
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import java.util.List;

final class RelyingParty {
  static final PasskeyRelyingParty EXAMPLE =
      PasskeyRelyingParty.of("example.com", "Example", List.of("https://example.com"));

  private RelyingParty() {}
}
```

An RP ID of `example.com` lets passkeys work on its subdomains too; list each
subdomain's origin. A ceremony inside an iframe on another site is refused
unless you name that site with `withTopOrigins`.

To sign in on a domain outside the RP ID, such as a customer's own domain,
name its origin with `withRelatedOrigins` and list the same origins in the
`origins` array of `https://{rpId}/.well-known/webauthn`. Browsers check that
file before they allow the ceremony.

## Implement the stores

`MemoryPasskeyStore` and `MemoryPasskeyChallengeStore` from
`udibo-oauth2-testing` are for development and tests. For production,
implement `PasskeyStore` over your database and `PasskeyChallengeStore` over
a store with expiry, such as Redis. The guards that must be atomic:

- `addPasskey` inserts only if the credential id is new and the user is under
  the limit, in one statement or transaction.
- `recordUse` updates the sign count only while it still equals the count the
  service read, and answers `false` when the passkey is gone, so a removed
  passkey cannot finish one last sign-in.
- `PasskeyChallengeStore.take` removes and returns the challenge in one step
  (`GETDEL`), so a challenge is spent once.

Prove them with `PasskeyStoreContract` and `PasskeyChallengeStoreContract`
from `udibo-oauth2-testing`.

## Register and sign in

Each ceremony has a start and a finish. The start answers a `PasskeyCeremony`
with the options for the browser and a `ceremonyId`; keep the id bound to the
browser (an `HttpOnly` cookie or your server session) and pass it to the
finish. Send `options().toJson()` to the browser, and read its answer back
with `PasskeyRegistrationResponse.fromJson` or
`PasskeyAuthenticationResponse.fromJson`.

This example plays the browser with `TestPasskeyAuthenticator` from
`udibo-oauth2-testing`, so it runs as a test:

```java
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import com.udibo.oauth2.identity.FinishPasskeyAuthentication;
import com.udibo.oauth2.identity.PasskeyAuthenticationOptions;
import com.udibo.oauth2.identity.PasskeyCeremony;
import com.udibo.oauth2.identity.PasskeyRegistration;
import com.udibo.oauth2.identity.PasskeyRegistrationOptions;
import com.udibo.oauth2.identity.PasskeyRelyingParty;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyUser;
import com.udibo.oauth2.identity.PasskeyVerification;
import com.udibo.oauth2.testing.MemoryPasskeyChallengeStore;
import com.udibo.oauth2.testing.MemoryPasskeyStore;
import com.udibo.oauth2.testing.TestPasskeyAuthenticator;
import java.util.List;
import org.junit.jupiter.api.Test;

class PasskeyTest {
  private final PasskeyRelyingParty relyingParty =
      PasskeyRelyingParty.of("example.com", "Example", List.of("https://example.com"));
  private final PasskeyService passkeys =
      PasskeyService.builder(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore()).build();
  private final TestPasskeyAuthenticator browser =
      TestPasskeyAuthenticator.builder("https://example.com").build();

  @Test
  void registersThenSignsIn() throws Exception {
    // Registration, for a user who is signed in. The user handle is your stable user id: keep
    // personal data out of it.
    PasskeyUser user = new PasskeyUser("user-1", "ada@example.com", "Ada");
    PasskeyCeremony<PasskeyRegistrationOptions> registering =
        passkeys.startRegistration(relyingParty, user);
    // Send registering.options().toJson() to the browser for navigator.credentials.create().
    PasskeyRegistration registered =
        passkeys.finishRegistration(
            relyingParty,
            registering.ceremonyId(),
            "user-1",
            browser.register(registering.options()),
            "Laptop");
    assertInstanceOf(PasskeyRegistration.Registered.class, registered);

    // Sign-in, with no username: the browser offers the passkeys it holds.
    PasskeyCeremony<PasskeyAuthenticationOptions> signingIn =
        passkeys.startAuthentication(relyingParty, null);
    // Send signingIn.options().toJson() to the browser for navigator.credentials.get().
    PasskeyVerification verified =
        passkeys.finishAuthentication(
            relyingParty,
            signingIn.ceremonyId(),
            browser.authenticate(signingIn.options()),
            FinishPasskeyAuthentication.withRateLimitKey("203.0.113.7"));
    PasskeyVerification.Verified ok = assertInstanceOf(PasskeyVerification.Verified.class, verified);
    assertEquals("user-1", ok.userId());
    // Check the account is still active and apply your MFA policy, then start the session.
  }
}
```

Call `startRegistration` only for a user who has just proved who they are:
right after sign-up, or behind a fresh sign-in. Adding a passkey to a
hijacked session gives the attacker a permanent way in.

`finishAuthentication` never starts a session. Like a password, a verified
passkey only tells you who this is; the account checks, the MFA gate and the
session are yours. On a refusal, say only that the passkey did not work; the
`PasskeyVerifyFailureReason` is for your logs.

Throttle anonymous sign-ins with `rateLimiter` on the builder and a key per
client (`FinishPasskeyAuthentication.withRateLimitKey`, such as the client's
IP address). Credential ids are never used as keys, since anyone can make one
up.

### Autofill

With a discoverable passkey, the browser can offer it in the username field's
autofill. Start an authentication with no user when the sign-in page loads,
and call `navigator.credentials.get()` with `mediation: "conditional"` and
the options; add `autocomplete="username webauthn"` to the field. The finish
is the same call as above.

## Choose the signature algorithms

The default is Ed25519, ES256 and RS256 (`PasskeyAlgorithm.DEFAULTS`), which
every current authenticator supports. `algorithms` changes the list, for
example to put the post-quantum ML-DSA algorithms first as authenticators
adopt them. For ML-DSA, use Java 24 or later or a Java 21 build that
includes ML-DSA.

```java
import com.udibo.oauth2.identity.PasskeyAlgorithm;
import com.udibo.oauth2.identity.PasskeyChallengeStore;
import com.udibo.oauth2.identity.PasskeyService;
import com.udibo.oauth2.identity.PasskeyStore;
import java.util.List;

final class PostQuantumPasskeys {
  static PasskeyService build(PasskeyStore store, PasskeyChallengeStore challenges) {
    return PasskeyService.builder(store, challenges)
        .algorithms(
            List.of(
                PasskeyAlgorithm.ML_DSA_65,
                PasskeyAlgorithm.EDDSA,
                PasskeyAlgorithm.ES256,
                PasskeyAlgorithm.RS256))
        .build();
  }

  private PostQuantumPasskeys() {}
}
```

Removing an algorithm locks out users whose passkeys use it, so only add to
the list once passkeys exist.

## Use a passkey as the second factor

After the first factor, start the authentication for that user and finish it
with `FinishPasskeyAuthentication.forUser`: only that user's passkeys are
offered, and a passkey of anyone else is refused.

`startAuthentication` with a user fails with `PASSKEY_NOT_REGISTERED` when
the user has no passkey, so check `listPasskeys` first and offer another
factor. The pending sign-in rules from
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path) apply: no
session until the second factor passes.

## Manage passkeys

`listPasskeys`, `renamePasskey` and `removePasskey` back a "your passkeys"
page; each takes the signed-in user's id and refuses a passkey that isn't
theirs.
