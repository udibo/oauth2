# Passwordless sign-in

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

Let users sign in with their email address alone: you mail them a link to
click, or a short code to type. Both are methods on the same
`IdentityService` as password sign-in, so the store and delivery setup from
[Add login over your database](add-login.md) carry over.

## Which one, and when

| | Sign-in link | Email code |
| --- | --- | --- |
| The user | Clicks a link in the email | Types six digits from the email |
| Works when the email opens on another device | No, when you bind it to the browser (recommended) | Yes |
| Guessable online | No: 32 random bytes | Yes, so every code has five tries and then dies |
| Default lifetime | 15 minutes (`signInLinkTtl`) | 10 minutes (`EmailOtpService.DEFAULT_TTL`) |

Codes suit apps where people read mail on their phone and sign in on a
laptop. Links are one click when it is the same device. Offering both is
common.

## Wire it up

Links need the token flow and a `sendSignInLink` hook. Codes need an
`EmailOtpService` over an `OtpStore`, passed to `otp`, and a
`sendSignInCode` hook. A `CodeDeliveryHook` receives the code itself, to put
in your email.

```java
import com.udibo.oauth2.identity.CodeDeliveryHook;
import com.udibo.oauth2.identity.DeliveryHook;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.EmailOtpService;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.OtpStore;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenFlowStore;

final class Passwordless {
  static <U extends IdentityUser> IdentityService<U> build(
      IdentityUserStore<U> users,
      TokenFlowStore links,
      OtpStore codes,
      DeliveryHook mailLink,
      CodeDeliveryHook mailCode) {
    return IdentityService.builder(users)
        .tokens(new TokenFlowService(links))
        .otp(EmailOtpService.builder(codes).build())
        .delivery(DeliveryHooks.builder().sendSignInLink(mailLink).sendSignInCode(mailCode).build())
        .baseUrl("https://auth.example.com")
        .build();
  }

  private Passwordless() {}
}
```

## Implement `OtpStore`

`MemoryOtpStore` from `udibo-oauth2-testing` is for development and tests.
In production, codes live in your database or Redis. The store keeps only a
SHA-256 of each code, bound to the email and purpose, plus its remaining
attempts. The method that must be atomic, `recordAttempt`, counts an attempt
before the code is compared, so no more than the budget of guesses ever reach
the comparison, even from parallel requests. Prove it with `OtpStoreContract`
from `udibo-oauth2-testing`.

## The request half: identical for everyone

`requestSignInLink` and `requestSignInCode` return normally whether or not
the address has an account, and report a failed send only through events.
Answer the user the same way in every case ("If that address has an account,
we sent it a link"), so the form cannot be used to find out who has an
account.

Each new request voids the previous link or code for that address.

## The verify half

A sign-in link opens your page at `/signin-link?token=...`; a code is typed
into your form. Either way the result names the user, and starting the
session is your job.

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.ConsumeSignInLinkOptions;
import com.udibo.oauth2.identity.ConsumeSignInLinkResult;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.SignInLinkBinding;
import com.udibo.oauth2.identity.VerifySignInCodeResult;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

final class PasswordlessPages<U extends IdentityUser> {
  private final IdentityService<U> identity;

  PasswordlessPages(IdentityService<U> identity) {
    this.identity = identity;
  }

  /** The "email me a link" form: answers the nonce to keep in an HttpOnly, __Host- cookie. */
  Secret requestLink(String email, @Nullable Secret heldNonce) throws Exception {
    SignInLinkBinding binding = SignInLinkBinding.create(heldNonce);
    identity.requestSignInLink(email, null, binding.binding());
    return binding.nonce();
  }

  /** The link's page: the user to start a session for, or empty with a "new link" page. */
  Optional<String> openLink(String token, @Nullable Secret nonceCookie) throws Exception {
    ConsumeSignInLinkResult result =
        identity.consumeSignInLink(token, new ConsumeSignInLinkOptions(nonceCookie, true));
    return switch (result) {
      case ConsumeSignInLinkResult.Success success -> Optional.of(success.userId());
      case ConsumeSignInLinkResult.Expired expired -> Optional.empty();
      case ConsumeSignInLinkResult.Invalid invalid -> Optional.empty();
      case ConsumeSignInLinkResult.OtherBrowser other -> Optional.empty();
    };
  }

  /** The code form, after requestSignInCode(email). */
  Optional<String> enterCode(String email, Secret code) throws Exception {
    return identity.verifySignInCode(email, code) instanceof VerifySignInCodeResult.Success ok
        ? Optional.of(ok.userId())
        : Optional.empty();
  }
}
```

Every refusal of a code is `Invalid`: wrong, expired, spent and unknown look
the same. A link answers `Expired`, `Invalid` or `OtherBrowser`; show the user
a "request a new link" page for each.

A successful link or code is a first factor like a password. When the user
has MFA, send them through the same challenge before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Bind links to the browser that asked

An unbound link signs in whoever opens it. Mail can be forwarded, previewed
by a scanner or read on a shared machine, so bind each link to the browser
that asked for it, as above. `SignInLinkBinding.create` returns a random
nonce for that browser to keep and its hash for the link to carry; the link
redeems only where the nonce hashes to the binding. A link opened in another
browser answers `OtherBrowser` and stays unspent, so the user can still open
it on the right device.

Pass the browser's existing nonce cookie to `SignInLinkBinding.create` when
it has one, so links it asked for earlier keep working. `requireBinding` on
`ConsumeSignInLinkOptions` refuses links minted without one.

## Throttling keys

Requests and verifications are throttled per address when you set
`IdentityRateLimiters` with sign-in link and sign-in code limiters through
`rateLimiters` (or one `rateLimiter` for every flow). The code budget stops
guessing a single code; the rate limit stops requesting fresh codes to guess
again. Add a per-IP limit at your route as well, since one attacker can try
many addresses.

## A password reset voids both

`resetPassword` voids every outstanding sign-in link and code for the user,
so a link mailed before the reset cannot be used after it.

## Codes for other purposes

`EmailOtpService` is the code machinery on its own, for a purpose other than
sign-in: confirming a new email address, or step-up before a sensitive
action. It keys codes by email and a purpose string, so a code minted for one
purpose never verifies another.

## Before going live

- Use stores shared by every instance for the token flow, the codes and the
  rate limits, and run each one's contract suite.
- Bind links to the browser and require the binding.
- Read the [deployment checklist](../../../docs/hardening-checklist.md).
