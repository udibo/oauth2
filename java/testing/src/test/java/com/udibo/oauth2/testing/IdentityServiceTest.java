package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.CodeDeliveryMessage;
import com.udibo.oauth2.identity.ConsumeSignInLinkOptions;
import com.udibo.oauth2.identity.ConsumeSignInLinkResult;
import com.udibo.oauth2.identity.CredentialMintFlow;
import com.udibo.oauth2.identity.DefaultAccountLockout;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.DeliveryHookName;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.DeliveryMessage;
import com.udibo.oauth2.identity.EmailOtpService;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityEvent;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityRateLimiters;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.LegacyPasswordVerifier;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.identity.PasswordNotCheckedException;
import com.udibo.oauth2.identity.PasswordResetFailureReason;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RevocableSessionService;
import com.udibo.oauth2.identity.SignInCodeFailureReason;
import com.udibo.oauth2.identity.SignInFailureReason;
import com.udibo.oauth2.identity.SignInLinkBinding;
import com.udibo.oauth2.identity.TokenFailureReason;
import com.udibo.oauth2.identity.TokenFlowRecord;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenFlowStore;
import com.udibo.oauth2.identity.TokenPurpose;
import com.udibo.oauth2.identity.UnlockAccountResult;
import com.udibo.oauth2.identity.VerifyEmailResult;
import com.udibo.oauth2.identity.VerifySignInCodeResult;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class IdentityServiceTest {
  private static final Secret PASSWORD = Secret.of("correct horse battery");
  private static final Secret WRONG = Secret.of("wrong horse battery");
  private static final String EMAIL = "ada@example.com";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final TableIdentityUserStore users = new TableIdentityUserStore();
  private final MemoryTokenFlowStore tokenStore = new MemoryTokenFlowStore();
  private final TokenFlowService tokens = new TokenFlowService(tokenStore, clock);
  private final PasswordIdentityService hasher = new PasswordIdentityService(1000);
  private final List<IdentityEvent> events = new ArrayList<>();
  private final List<Duration> sleeps = new ArrayList<>();
  private final List<DeliveryMessage> mail = new ArrayList<>();
  private final List<CodeDeliveryMessage> codes = new ArrayList<>();
  private final MemoryOtpStore otpStore = new MemoryOtpStore();

  private DeliveryHooks hooks() {
    return DeliveryHooks.builder()
        .sendEmailVerification(mail::add)
        .sendPasswordReset(mail::add)
        .sendAccountUnlock(mail::add)
        .sendSignInLink(mail::add)
        .sendSignInCode(codes::add)
        .build();
  }

  private IdentityService.Builder<TableIdentityUserStore.User> builder() {
    return IdentityService.builder(users)
        .tokens(tokens)
        .passwords(hasher)
        .sleeper(sleeps::add)
        .delivery(hooks())
        .otp(EmailOtpService.builder(otpStore).clock(clock).build())
        .onEvent(events::add)
        .clock(clock);
  }

  private TableIdentityUserStore.User signUp(IdentityService<TableIdentityUserStore.User> service)
      throws Exception {
    return service.signUp(PASSWORD, Map.of("identifier", "ada", "email", EMAIL));
  }

  private <T extends IdentityEvent> List<T> eventsOf(Class<T> type) {
    List<T> found = new ArrayList<>();
    for (IdentityEvent event : events) {
      if (type.isInstance(event)) {
        found.add(type.cast(event));
      }
    }
    return found;
  }

  private static String tokenOf(DeliveryMessage message) {
    return message.token().expose();
  }

  @Test
  void signsUpAndSignsIn() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    assertEquals(List.of(new IdentityEvent.SignUp(user.id())), events);
    assertEquals(Optional.of(user), service.signIn("  ada ", PASSWORD));
    assertEquals(Optional.of(user), service.signIn("\ufeff\u00a0ada\u3000", PASSWORD));
    assertEquals(
        List.of(
            new IdentityEvent.SignInSucceeded(user.id(), "ada"),
            new IdentityEvent.SignInSucceeded(user.id(), "ada")),
        eventsOf(IdentityEvent.SignInSucceeded.class));
    assertTrue(sleeps.isEmpty(), "a success is never held");
    assertTrue(service.toString().contains("ENFORCE"));
  }

  @Test
  void signUpEnforcesThePolicy() {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    IdentityException e =
        assertThrows(
            IdentityException.class,
            () -> service.signUp(Secret.of("short"), Map.of("identifier", "a")));
    assertEquals(IdentityErrorCode.WEAK_PASSWORD, e.code());
  }

  @Test
  void refusalsAreHeldToTheFloorAndReportTheirReason() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder().failedSignInFloor(Duration.ofSeconds(5)).build();
    TableIdentityUserStore.User user = signUp(service);
    assertEquals(Optional.empty(), service.signIn("ada", WRONG));
    assertEquals(Optional.empty(), service.signIn("nobody", WRONG));
    assertEquals(Optional.empty(), service.signIn("   ", WRONG));
    users.removeCredential(user.id());
    assertEquals(Optional.empty(), service.signIn("ada", PASSWORD));
    assertEquals(
        List.of(
            new IdentityEvent.SignInFailed("ada", SignInFailureReason.WRONG_PASSWORD, user.id()),
            new IdentityEvent.SignInFailed("nobody", SignInFailureReason.UNKNOWN_IDENTIFIER, null),
            new IdentityEvent.SignInFailed("", SignInFailureReason.UNKNOWN_IDENTIFIER, null),
            new IdentityEvent.SignInFailed("ada", SignInFailureReason.NO_PASSWORD, user.id())),
        eventsOf(IdentityEvent.SignInFailed.class));
    assertEquals(4, sleeps.size());
    for (Duration sleep : sleeps) {
      assertTrue(sleep.compareTo(Duration.ofSeconds(4)) > 0, sleep.toString());
    }
  }

  @Test
  void aZeroFloorHoldsNothingAndANegativeOneFallsBack() throws Exception {
    IdentityService<TableIdentityUserStore.User> none =
        builder().failedSignInFloor(Duration.ZERO).build();
    none.signIn("nobody", WRONG);
    assertTrue(sleeps.isEmpty());
    IdentityService<TableIdentityUserStore.User> fallback =
        builder().failedSignInFloor(Duration.ofSeconds(-1)).build();
    fallback.signIn("nobody", WRONG);
    assertEquals(1, sleeps.size());
    assertTrue(sleeps.get(0).compareTo(IdentityService.DEFAULT_FAILED_SIGN_IN_FLOOR) <= 0);
  }

  @Test
  void normalizesIdentifiersAndThrottlesSignIn() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(2).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service =
        builder().rateLimiter(limiter).normalizeIdentifier(s -> s.toLowerCase(Locale.ROOT)).build();
    TableIdentityUserStore.User user = signUp(service);
    service.signIn("ADA", WRONG);
    service.signIn("Ada", WRONG);
    IdentityException limited =
        assertThrows(IdentityException.class, () -> service.signIn("ada", PASSWORD));
    assertEquals(IdentityErrorCode.RATE_LIMITED, limited.code());
    assertEquals(1, eventsOf(IdentityEvent.SignInRateLimited.class).size());
    service.resetSignInThrottle(" ADA ");
    assertEquals(Optional.of(user), service.signIn("ADA", PASSWORD));
  }

  @Test
  void withoutANormalizerTheWindowIsLowerCased() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(1).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service = builder().rateLimiter(limiter).build();
    signUp(service);
    service.signIn("ADA", WRONG);
    assertThrows(IdentityException.class, () -> service.signIn("ada", WRONG));
    IdentityService<TableIdentityUserStore.User> logOnly =
        builder()
            .rateLimiters(IdentityRateLimiters.builder().signIn(limiter).build())
            .protectionMode(ProtectionMode.LOG_ONLY)
            .build();
    assertTrue(logOnly.signIn("ada", PASSWORD).isPresent());
  }

  @Test
  void locksTheAccountAndRefusesLockedSignIns() throws Exception {
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(new MemoryLockoutStore()).maxAttempts(2).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service = builder().lockout(lockout).build();
    TableIdentityUserStore.User user = signUp(service);
    service.signIn("ada", WRONG);
    service.signIn("ada", WRONG);
    List<IdentityEvent.Lockout> locks = eventsOf(IdentityEvent.Lockout.class);
    assertEquals(1, locks.size());
    assertEquals(2, locks.get(0).failures());
    assertTrue(locks.get(0).enforced());
    assertEquals(Optional.empty(), service.signIn("ada", PASSWORD));
    assertEquals(
        List.of(new IdentityEvent.SignInLocked(user.id(), "ada", true)),
        eventsOf(IdentityEvent.SignInLocked.class));
    IdentityService<TableIdentityUserStore.User> logOnly =
        builder().lockout(lockout).protectionMode(ProtectionMode.LOG_ONLY).build();
    assertEquals(Optional.of(user), logOnly.signIn("ada", PASSWORD));
    assertFalse(lockout.status(user.id()).locked(), "a success clears the lock");
  }

  @Test
  void rehashesAWeakCredentialOnSignIn() throws Exception {
    PasswordIdentityService weak = new PasswordIdentityService(500);
    TableIdentityUserStore.User user =
        users.create(Map.of("identifier", "ada", "email", EMAIL), weak.hash(PASSWORD));
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    assertEquals(Optional.of(user), service.signIn("ada", PASSWORD));
    PasswordCredential stored = users.getCredential(user.id()).orElseThrow();
    assertFalse(hasher.needsRehash(stored));
  }

  @Test
  void upgradesAnImportedPassword() throws Exception {
    TableIdentityUserStore.User user =
        users.create(Map.of("identifier", "ada", "email", EMAIL), hasher.hash(PASSWORD));
    users.removeCredential(user.id());
    users.setLegacyCredential(user.id(), Secret.of("legacy$" + PASSWORD.expose()));
    LegacyPasswordVerifier verifier =
        new LegacyPasswordVerifier() {
          @Override
          public String id() {
            return "plain";
          }

          @Override
          public boolean canVerify(Secret phc) {
            return phc.expose().startsWith("legacy$");
          }

          @Override
          public boolean verify(Secret password, Secret phc) throws Exception {
            if (password.expose().equals("unchecked password")) {
              throw new PasswordNotCheckedException();
            }
            if (password.expose().equals("boom password")) {
              throw new IllegalStateException("echoes " + password.expose());
            }
            return phc.expose().equals("legacy$" + password.expose());
          }
        };
    IdentityService<TableIdentityUserStore.User> service =
        builder().legacyVerifiers(List.of(verifier)).build();
    assertEquals(Optional.empty(), service.signIn("ada", WRONG));
    assertEquals(Optional.empty(), service.signIn("ada", Secret.of("unchecked password")));
    assertEquals(Optional.empty(), service.signIn("ada", Secret.of("boom password")));
    assertEquals(Optional.of(user), service.signIn("ada", PASSWORD));
    assertEquals(
        List.of(new IdentityEvent.PasswordUpgraded(user.id(), "plain")),
        eventsOf(IdentityEvent.PasswordUpgraded.class));
    assertTrue(users.getLegacyCredential(user.id()).isEmpty());
    assertTrue(users.getCredential(user.id()).isPresent());
    assertEquals(
        List.of(
            SignInFailureReason.WRONG_PASSWORD,
            SignInFailureReason.NOT_CHECKED,
            SignInFailureReason.WRONG_PASSWORD),
        eventsOf(IdentityEvent.SignInFailed.class).stream()
            .map(IdentityEvent.SignInFailed::reason)
            .toList());
  }

  @Test
  void anImportedHashNoVerifierAcceptsIsAWrongPassword() throws Exception {
    TableIdentityUserStore.User user =
        users.create(Map.of("identifier", "ada", "email", EMAIL), hasher.hash(PASSWORD));
    users.removeCredential(user.id());
    users.setLegacyCredential(user.id(), Secret.of("$unknown$x"));
    LegacyPasswordVerifier never =
        new LegacyPasswordVerifier() {
          @Override
          public String id() {
            return "never";
          }

          @Override
          public boolean canVerify(Secret phc) {
            return false;
          }

          @Override
          public boolean verify(Secret password, Secret phc) {
            return false;
          }
        };
    IdentityService<TableIdentityUserStore.User> service =
        builder().legacyVerifiers(List.of(never)).build();
    assertEquals(Optional.empty(), service.signIn("ada", PASSWORD));
  }

  @Test
  void resolvesUnknownIdentifiers() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder()
            .resolveUnknownIdentifier((identifier, password) ->
                switch (password.expose()) {
                  case "create me please" ->
                      users.create(
                          Map.of("identifier", identifier, "email", identifier + "@x.test"),
                          hasher.hash(password));
                  case "not checked here" -> throw new PasswordNotCheckedException();
                  case "throws loudly" -> throw new IllegalStateException(password.expose());
                  case "wrong account" -> new TableIdentityUserStore.User("user-404", identifier);
                  default -> null;
                })
            .build();
    Optional<TableIdentityUserStore.User> created =
        service.signIn("grace", Secret.of("create me please"));
    assertTrue(created.isPresent());
    assertEquals(Optional.empty(), service.signIn("hopper", Secret.of("not checked here")));
    assertEquals(Optional.empty(), service.signIn("hopper", Secret.of("throws loudly")));
    assertEquals(Optional.empty(), service.signIn("hopper", Secret.of("wrong account")));
    assertEquals(Optional.empty(), service.signIn("hopper", Secret.of("nothing matches")));
    assertEquals(
        List.of(
            SignInFailureReason.NOT_CHECKED,
            SignInFailureReason.UNKNOWN_IDENTIFIER,
            SignInFailureReason.UNKNOWN_IDENTIFIER,
            SignInFailureReason.UNKNOWN_IDENTIFIER),
        eventsOf(IdentityEvent.SignInFailed.class).stream()
            .map(IdentityEvent.SignInFailed::reason)
            .toList());
  }

  @Test
  void aResolvedButLockedAccountIsRefused() throws Exception {
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(new MemoryLockoutStore()).maxAttempts(1).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service =
        builder()
            .lockout(lockout)
            .resolveUnknownIdentifier((identifier, password) -> {
              TableIdentityUserStore.User user =
                  users.create(Map.of("identifier", identifier), hasher.hash(password));
              lockout.reserveAttempt(user.id());
              return user;
            })
            .build();
    assertEquals(Optional.empty(), service.signIn("grace", PASSWORD));
    assertEquals(1, eventsOf(IdentityEvent.SignInLocked.class).size());
  }

  @Test
  void resetsAPasswordAndRevokesSessions() throws Exception {
    List<String> revokedFor = new ArrayList<>();
    RevocableSessionService sessions =
        new RevocableSessionService() {
          @Override
          public int revokeAllByUser(String userId) {
            revokedFor.add(userId);
            return 3;
          }

          @Override
          public int revokeOthers(String userId, String keepSessionId) {
            return 0;
          }
        };
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(new MemoryLockoutStore()).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service =
        builder().sessions(sessions).lockout(lockout).baseUrl("https://app.example").build();
    TableIdentityUserStore.User user = signUp(service);
    users.startSession(user.id());
    service.requestSignInCode(EMAIL);
    service.requestPasswordReset(" " + EMAIL + " ");
    DeliveryMessage reset = mail.get(mail.size() - 1);
    assertEquals(EMAIL, reset.to());
    assertEquals("https://app.example/reset-password?token=" + tokenOf(reset), reset.url());
    assertThrows(
        IdentityException.class, () -> service.resetPassword(tokenOf(reset), Secret.of("short")));
    Secret newPassword = Secret.of("a brand new password");
    assertEquals(Optional.of(user.id()), service.resetPassword(tokenOf(reset), newPassword));
    assertEquals(Optional.empty(), service.resetPassword(tokenOf(reset), newPassword));
    assertEquals(List.of(user.id()), revokedFor);
    assertEquals(
        List.of(new IdentityEvent.PasswordResetCompleted(user.id(), 4)),
        eventsOf(IdentityEvent.PasswordResetCompleted.class));
    assertEquals(Optional.of(user), service.signIn("ada", newPassword));
    assertEquals(
        VerifySignInCodeResult.Invalid.class,
        service.verifySignInCode(EMAIL, codes.get(0).code()).getClass(),
        "the reset voids the pending sign-in code");
    assertEquals(
        List.of(
            new IdentityEvent.PasswordResetRequested(EMAIL, user.id()),
            new IdentityEvent.PasswordResetFailed(PasswordResetFailureReason.INVALID_TOKEN, null)),
        events.stream()
            .filter(e ->
                e instanceof IdentityEvent.PasswordResetRequested
                    || e instanceof IdentityEvent.PasswordResetFailed)
            .toList());
    assertEquals(3, sleeps.size(), "both requests and the refused code are held to the floor");
  }

  @Test
  void aResetForAnUnknownOrUnmailableAddressSendsNothing() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestPasswordReset("nobody@example.com");
    users.removeEmail(user.id());
    users.setEmail(user.id(), EMAIL);
    TableIdentityUserStore.User other =
        users.create(Map.of("identifier", "noemail", "email", "n@x.test"), hasher.hash(PASSWORD));
    users.removeEmail(other.id());
    assertTrue(mail.isEmpty());
    assertEquals(
        List.of(new IdentityEvent.PasswordResetRequested("nobody@example.com", null)),
        eventsOf(IdentityEvent.PasswordResetRequested.class));
  }

  @Test
  void aResetLinkDiesWhenTheAddressMoves() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestPasswordReset(EMAIL);
    String token = tokenOf(mail.get(0));
    users.setEmail(user.id(), "moved@example.com");
    assertEquals(Optional.empty(), service.resetPassword(token, Secret.of("a brand new password")));
    users.setEmail(user.id(), EMAIL);
    assertEquals(
        Optional.of(user.id()), service.resetPassword(token, Secret.of("a brand new password")));
  }

  @Test
  void resetFailuresAfterTheLinkIsSpentAreReported() throws Exception {
    RevocableSessionService failing =
        new RevocableSessionService() {
          @Override
          public int revokeAllByUser(String userId) {
            throw new IllegalStateException("sessions down");
          }

          @Override
          public int revokeOthers(String userId, String keepSessionId) {
            return 0;
          }
        };
    IdentityService<TableIdentityUserStore.User> service = builder().sessions(failing).build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestPasswordReset(EMAIL);
    assertThrows(
        IllegalStateException.class,
        () -> service.resetPassword(tokenOf(mail.get(0)), Secret.of("a brand new password")));
    service.requestPasswordReset(EMAIL);
    users.failNextReset(TableIdentityUserStore.Step.CREDENTIAL);
    assertThrows(
        IllegalStateException.class,
        () -> service.resetPassword(tokenOf(mail.get(1)), Secret.of("a brand new password")));
    assertEquals(
        List.of(
            new IdentityEvent.PasswordResetFailed(
                PasswordResetFailureReason.SESSION_REVOCATION_FAILED, user.id()),
            new IdentityEvent.PasswordResetFailed(
                PasswordResetFailureReason.CREDENTIAL_WRITE_FAILED, user.id())),
        eventsOf(IdentityEvent.PasswordResetFailed.class));
    assertTrue(eventsOf(IdentityEvent.PasswordResetCompleted.class).isEmpty());
  }

  @Test
  void verifiesEmailOnlyForTheSignedInAccount() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder().baseUrl("https://app.example").build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestEmailVerification(user.id(), EMAIL);
    String token = tokenOf(mail.get(0));
    assertInstanceOf(VerifyEmailResult.SignInRequired.class, service.verifyEmail(token, null));
    assertInstanceOf(VerifyEmailResult.SignInRequired.class, service.verifyEmail(token, ""));
    assertInstanceOf(VerifyEmailResult.WrongAccount.class, service.verifyEmail(token, "user-99"));
    assertFalse(users.isEmailVerified(user.id()));
    VerifyEmailResult result = service.verifyEmail(token, user.id());
    assertEquals(new VerifyEmailResult.Success(user.id(), EMAIL), result);
    assertEquals("success", result.status());
    assertTrue(users.isEmailVerified(user.id()));
    assertInstanceOf(VerifyEmailResult.Invalid.class, service.verifyEmail(token, user.id()));
    service.requestEmailVerification(user.id(), EMAIL);
    clock.advance(Duration.ofHours(25));
    assertInstanceOf(
        VerifyEmailResult.Expired.class, service.verifyEmail(tokenOf(mail.get(1)), user.id()));
    assertEquals(
        List.of(TokenFailureReason.INVALID, TokenFailureReason.EXPIRED),
        eventsOf(IdentityEvent.EmailVerificationFailed.class).stream()
            .map(IdentityEvent.EmailVerificationFailed::reason)
            .toList());
  }

  @Test
  void unlocksAnAccountThroughItsLink() throws Exception {
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(new MemoryLockoutStore()).maxAttempts(1).clock(clock).build();
    IdentityService<TableIdentityUserStore.User> service =
        builder().lockout(lockout).accountUnlockTtl(Duration.ofMinutes(5)).build();
    TableIdentityUserStore.User user = signUp(service);
    service.signIn("ada", WRONG);
    assertTrue(lockout.status(user.id()).locked());
    service.requestAccountUnlock(user.id(), EMAIL);
    String token = tokenOf(mail.get(0));
    assertEquals(new UnlockAccountResult.Success(user.id()), service.unlockAccount(token));
    assertFalse(lockout.status(user.id()).locked());
    assertInstanceOf(UnlockAccountResult.Invalid.class, service.unlockAccount(token));
    service.requestAccountUnlock(user.id(), EMAIL);
    clock.advance(Duration.ofMinutes(6));
    assertInstanceOf(
        UnlockAccountResult.Expired.class, service.unlockAccount(tokenOf(mail.get(1))));
  }

  @Test
  void signInLinksBindToTheRequestingBrowser() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder().baseUrl("https://app.example").signInLinkTtl(Duration.ofMinutes(5)).build();
    TableIdentityUserStore.User user = signUp(service);
    SignInLinkBinding binding = SignInLinkBinding.create();
    service.requestSignInLink(EMAIL, Duration.ofMinutes(2), binding.binding());
    DeliveryMessage link = mail.get(0);
    assertEquals(binding.binding(), link.binding());
    assertEquals(
        "https://app.example/signin-link?token=" + tokenOf(link) + "&binding=" + binding.binding(),
        link.url());
    assertInstanceOf(
        ConsumeSignInLinkResult.OtherBrowser.class, service.consumeSignInLink(tokenOf(link)));
    ConsumeSignInLinkResult result =
        service.consumeSignInLink(
            tokenOf(link), new ConsumeSignInLinkOptions(binding.nonce(), true));
    assertEquals(new ConsumeSignInLinkResult.Success(user.id(), EMAIL), result);
    assertInstanceOf(
        ConsumeSignInLinkResult.Invalid.class, service.consumeSignInLink(tokenOf(link)));
    service.requestSignInLink(EMAIL);
    DeliveryMessage unbound = mail.get(1);
    assertInstanceOf(
        ConsumeSignInLinkResult.OtherBrowser.class,
        service.consumeSignInLink(tokenOf(unbound), new ConsumeSignInLinkOptions(null, true)));
    clock.advance(Duration.ofMinutes(6));
    assertInstanceOf(
        ConsumeSignInLinkResult.Expired.class, service.consumeSignInLink(tokenOf(unbound)));
    assertEquals(
        List.of(
            TokenFailureReason.OTHER_BROWSER,
            TokenFailureReason.INVALID,
            TokenFailureReason.OTHER_BROWSER,
            TokenFailureReason.EXPIRED),
        eventsOf(IdentityEvent.SignInLinkFailed.class).stream()
            .map(IdentityEvent.SignInLinkFailed::reason)
            .toList());
    service.requestSignInLink("nobody@example.com");
    assertEquals(2, mail.size());
  }

  @Test
  void anUnboundLinkRedeemsWithoutANonce() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestSignInLink(EMAIL);
    assertNull(mail.get(0).url());
    assertEquals(
        new ConsumeSignInLinkResult.Success(user.id(), EMAIL),
        service.consumeSignInLink(tokenOf(mail.get(0))));
    String raw =
        tokens
            .create(TokenPurpose.SIGN_IN, user.id(), null, Duration.ofMinutes(1), false)
            .token()
            .expose();
    assertEquals(
        new ConsumeSignInLinkResult.Success(user.id(), null), service.consumeSignInLink(raw));
  }

  @Test
  void signInCodesVerifyOnceAndNeverRevealAccounts() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    service.requestSignInCode(EMAIL);
    service.requestSignInCode("nobody@example.com");
    assertEquals(1, codes.size());
    Secret code = codes.get(0).code();
    assertInstanceOf(
        VerifySignInCodeResult.Invalid.class, service.verifySignInCode(EMAIL, Secret.of("000000")));
    assertInstanceOf(
        VerifySignInCodeResult.Invalid.class, service.verifySignInCode("nobody@example.com", code));
    VerifySignInCodeResult ok = service.verifySignInCode(EMAIL, code);
    assertEquals(new VerifySignInCodeResult.Success(user.id()), ok);
    assertEquals("success", ok.status());
    assertEquals(
        List.of(SignInCodeFailureReason.INVALID, SignInCodeFailureReason.UNKNOWN_EMAIL),
        eventsOf(IdentityEvent.SignInCodeFailed.class).stream()
            .map(IdentityEvent.SignInCodeFailed::reason)
            .toList());
    service.requestSignInCode(EMAIL);
    clock.advance(Duration.ofMinutes(11));
    service.verifySignInCode(EMAIL, codes.get(1).code());
    assertEquals(
        SignInCodeFailureReason.EXPIRED,
        eventsOf(IdentityEvent.SignInCodeFailed.class).get(2).reason());
  }

  @Test
  void aCodeLocksAfterItsAttemptBudget() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder()
            .otp(EmailOtpService.builder(otpStore).maxAttempts(1).clock(clock).build())
            .build();
    signUp(service);
    service.requestSignInCode(EMAIL);
    service.verifySignInCode(EMAIL, Secret.of("000000"));
    service.verifySignInCode(EMAIL, codes.get(0).code());
    List<SignInCodeFailureReason> reasons =
        eventsOf(IdentityEvent.SignInCodeFailed.class).stream()
            .map(IdentityEvent.SignInCodeFailed::reason)
            .toList();
    assertTrue(
        reasons.contains(SignInCodeFailureReason.LOCKED) || reasons.size() == 2,
        reasons.toString());
  }

  @Test
  void aThrowingHookInvalidatesWhatItWasSending() throws Exception {
    DeliveryHooks failing =
        DeliveryHooks.builder()
            .sendSignInLink(message -> {
              mail.add(message);
              throw new IllegalStateException("smtp down");
            })
            .sendSignInCode(message -> {
              codes.add(message);
              throw new IllegalStateException("sms down");
            })
            .build();
    IdentityService<TableIdentityUserStore.User> service = builder().delivery(failing).build();
    signUp(service);
    service.requestSignInLink(EMAIL);
    service.requestSignInCode(EMAIL);
    assertInstanceOf(
        ConsumeSignInLinkResult.Invalid.class, service.consumeSignInLink(tokenOf(mail.get(0))));
    assertInstanceOf(
        VerifySignInCodeResult.Invalid.class, service.verifySignInCode(EMAIL, codes.get(0).code()));
    assertEquals(
        List.of(
            new IdentityEvent.DeliveryFailed(DeliveryHookName.SEND_SIGN_IN_LINK, true, "smtp down"),
            new IdentityEvent.DeliveryFailed(DeliveryHookName.SEND_SIGN_IN_CODE, true, "sms down")),
        eventsOf(IdentityEvent.DeliveryFailed.class));
  }

  @Test
  void aMintFailureIsTrappedAndReported() throws Exception {
    TokenFlowStore down =
        new TokenFlowStore() {
          @Override
          public void save(TokenFlowRecord record) {
            throw new IllegalStateException("store down");
          }

          @Override
          public Optional<TokenFlowRecord> get(String tokenHash) {
            return Optional.empty();
          }

          @Override
          public boolean markConsumed(String tokenHash, Instant consumedAt) {
            return false;
          }

          @Override
          public void deleteBySubject(String purpose, String subject) {}

          @Override
          public void replacePending(TokenFlowRecord record) {
            throw new IllegalStateException("store down");
          }
        };
    TokenFlowService broken = new TokenFlowService(down, clock);
    IdentityService<TableIdentityUserStore.User> service = builder().tokens(broken).build();
    signUp(service);
    service.requestPasswordReset(EMAIL);
    service.requestSignInLink(EMAIL);
    assertEquals(
        List.of(
            new IdentityEvent.CredentialMintFailed(CredentialMintFlow.PASSWORD_RESET, "store down"),
            new IdentityEvent.CredentialMintFailed(CredentialMintFlow.SIGNIN_LINK, "store down")),
        eventsOf(IdentityEvent.CredentialMintFailed.class));
    assertEquals(2, sleeps.size());
  }

  @Test
  void requiresTheServicesAFlowNeeds() {
    IdentityService<TableIdentityUserStore.User> bare =
        IdentityService.builder(users).sleeper(sleeps::add).build();
    assertThrows(IllegalStateException.class, () -> bare.requestPasswordReset(EMAIL));
    assertThrows(IllegalStateException.class, () -> bare.resetPassword("t", PASSWORD));
    assertThrows(IllegalStateException.class, () -> bare.requestEmailVerification("u", EMAIL));
    assertThrows(IllegalStateException.class, () -> bare.verifyEmail("t", "u"));
    assertThrows(IllegalStateException.class, () -> bare.requestAccountUnlock("u", EMAIL));
    assertThrows(IllegalStateException.class, () -> bare.unlockAccount("t"));
    assertThrows(IllegalStateException.class, () -> bare.requestSignInLink(EMAIL));
    assertThrows(IllegalStateException.class, () -> bare.consumeSignInLink("t"));
    assertThrows(IllegalStateException.class, () -> bare.requestSignInCode(EMAIL));
    assertThrows(IllegalStateException.class, () -> bare.verifySignInCode(EMAIL, PASSWORD));
    assertThrows(IllegalArgumentException.class, () -> builder().passwordResetTtl(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().emailVerificationTtl(Duration.ofSeconds(-1)));
  }

  @Test
  void mailFlowsAreThrottledByDefault() throws Exception {
    IdentityService<TableIdentityUserStore.User> service = builder().build();
    TableIdentityUserStore.User user = signUp(service);
    for (int i = 0; i < 10; i++) {
      service.requestEmailVerification(user.id(), EMAIL);
    }
    IdentityException limited =
        assertThrows(
            IdentityException.class, () -> service.requestEmailVerification(user.id(), EMAIL));
    assertEquals(IdentityErrorCode.RATE_LIMITED, limited.code());
    assertEquals(1, eventsOf(IdentityEvent.EmailVerificationRateLimited.class).size());
    assertTrue(limited.retryAfter().isPresent());
  }

  @Test
  void aHookThatThrowsNeverChangesTheAnswer() throws Exception {
    IdentityService<TableIdentityUserStore.User> service =
        builder()
            .onEvent(event -> {
              throw new IllegalStateException("audit down");
            })
            .build();
    TableIdentityUserStore.User user = signUp(service);
    assertEquals(Optional.of(user), service.signIn("ada", PASSWORD));
    assertSame(user, service.signIn("ada", PASSWORD).orElseThrow());
  }
}
