package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityEvent;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.MfaEnrollmentConfirmation;
import com.udibo.oauth2.identity.MfaEnrollmentStart;
import com.udibo.oauth2.identity.MfaEnrollmentStatus;
import com.udibo.oauth2.identity.MfaMethod;
import com.udibo.oauth2.identity.MfaService;
import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.identity.MfaTotpRecord;
import com.udibo.oauth2.identity.MfaVerification;
import com.udibo.oauth2.identity.MfaVerifyFailureReason;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimitResult;
import com.udibo.oauth2.identity.RateLimiter;
import com.udibo.oauth2.identity.Totp;
import com.udibo.oauth2.identity.TotpAlgorithm;
import com.udibo.oauth2.identity.TotpParams;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class MfaServiceTest {
  private static final String USER = "user-1";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryMfaStore store = new MemoryMfaStore();
  private final List<IdentityEvent> events = new ArrayList<>();

  private MfaService.Builder builder() {
    return MfaService.builder(store).clock(clock).onEvent(events::add);
  }

  private Secret code(Secret secret) {
    return Secret.of(Totp.generateCode(secret, clock.instant(), TotpParams.DEFAULTS));
  }

  private Secret enroll(MfaService mfa) throws Exception {
    MfaEnrollmentStart start = mfa.startEnrollment(USER, "Acme", "a@example.com");
    return start.base32();
  }

  private List<Secret> confirm(MfaService mfa, Secret secret) throws Exception {
    MfaEnrollmentConfirmation confirmation = mfa.confirmEnrollment(USER, code(secret));
    assertTrue(confirmation.confirmed());
    return confirmation.recoveryCodes();
  }

  @Test
  void runsTheFullLifecycle() throws Exception {
    MfaService mfa = builder().build();
    assertEquals(MfaEnrollmentStatus.NONE, mfa.enrollmentStatus(USER));
    MfaEnrollmentStart start = mfa.startEnrollment(USER, "Acme", "a@example.com");
    assertTrue(start.otpauthUri().expose().startsWith("otpauth://totp/Acme:a%40example.com?"));
    assertTrue(start.otpauthUri().expose().contains("secret=" + start.base32().expose()));
    assertEquals(MfaEnrollmentStatus.PENDING, mfa.enrollmentStatus(USER));
    assertFalse(mfa.isEnrolled(USER));
    List<Secret> recovery = confirm(mfa, start.base32());
    assertEquals(10, recovery.size());
    assertEquals(MfaEnrollmentStatus.ACTIVE, mfa.enrollmentStatus(USER));
    assertTrue(mfa.isEnrolled(USER));

    clock.advance(Duration.ofSeconds(30));
    Secret totp = code(start.base32());
    assertEquals(new MfaVerification.TotpAccepted(), mfa.verify(USER, totp));
    assertEquals(
        new MfaVerification.Refused(MfaVerifyFailureReason.REPLAYED), mfa.verify(USER, totp));

    MfaVerification recovered = mfa.verify(USER, recovery.get(0));
    assertEquals(new MfaVerification.RecoveryAccepted(9), recovered);
    assertTrue(recovered.valid());
    assertFalse(mfa.verify(USER, recovery.get(0)).valid());

    List<Secret> fresh = mfa.regenerateRecoveryCodes(USER);
    assertFalse(mfa.verify(USER, recovery.get(1)).valid());
    assertTrue(mfa.verify(USER, fresh.get(0)).valid());

    mfa.disable(USER);
    assertFalse(mfa.isEnrolled(USER));
    assertEquals(List.of(), store.getRecoveryHashes(USER));
    assertEquals(
        new MfaVerification.Refused(MfaVerifyFailureReason.INVALID),
        mfa.verify(USER, fresh.get(1)));
    assertEquals(
        List.of(
            "mfa.enrollment.confirmed",
            "mfa.verify.succeeded",
            "mfa.verify.failed",
            "mfa.verify.succeeded",
            "mfa.verify.failed",
            "mfa.recovery_codes.regenerated",
            "mfa.verify.failed",
            "mfa.verify.succeeded",
            "mfa.disabled",
            "mfa.verify.failed"),
        events.stream().map(IdentityEvent::type).toList());
    assertEquals(new IdentityEvent.MfaVerifySucceeded(USER, MfaMethod.RECOVERY, 9), events.get(3));
  }

  @Test
  void acceptsRecoveryCodesInAnyCaseWithoutSeparators() throws Exception {
    MfaService mfa = builder().build();
    List<Secret> recovery = confirm(mfa, enroll(mfa));
    String code = recovery.get(0).expose().toLowerCase(java.util.Locale.ROOT).replace("-", "");
    assertTrue(mfa.verify(USER, Secret.of(code)).valid());
  }

  @Test
  void ignoresAPendingSecretUntilConfirmed() throws Exception {
    MfaService mfa = builder().build();
    Secret secret = enroll(mfa);
    assertEquals(
        new MfaVerification.Refused(MfaVerifyFailureReason.INVALID),
        mfa.verify(USER, code(secret)));
  }

  @Test
  void refusesWrongOrMissingConfirmations() throws Exception {
    MfaService mfa = builder().build();
    assertFalse(mfa.confirmEnrollment(USER, Secret.of("123456")).confirmed());
    Secret secret = enroll(mfa);
    String right = code(secret).expose();
    String wrong = right.equals("000000") ? "111111" : "000000";
    assertEquals(
        MfaEnrollmentConfirmation.notConfirmed(), mfa.confirmEnrollment(USER, Secret.of(wrong)));
    assertFalse(mfa.isEnrolled(USER));
  }

  @Test
  void refusesEnrollmentWhileActiveAndAllowsItAfterDisable() throws Exception {
    MfaService mfa = builder().build();
    confirm(mfa, enroll(mfa));
    IdentityException e = assertThrows(IdentityException.class, () -> enroll(mfa));
    assertEquals(IdentityErrorCode.MFA_ALREADY_ENROLLED, e.code());
    assertThrows(IdentityException.class, () -> mfa.confirmEnrollment(USER, Secret.of("123456")));
    mfa.disable(USER);
    confirm(mfa, enroll(mfa));
  }

  @Test
  void doesNotConfirmAReplacedPendingSecret() throws Exception {
    MfaService mfa = builder().build();
    Secret first = enroll(mfa);
    Secret second = enroll(mfa);
    Secret firstCode = code(first);
    if (!firstCode.matches(code(second))) {
      assertFalse(mfa.confirmEnrollment(USER, firstCode).confirmed());
    }
    confirm(mfa, second);
  }

  @Test
  void refusesTheConfirmationCodeReplayedAsTheFirstVerification() throws Exception {
    MfaService mfa = builder().build();
    Secret secret = enroll(mfa);
    Secret confirmation = code(secret);
    assertTrue(mfa.confirmEnrollment(USER, confirmation).confirmed());
    assertEquals(
        new MfaVerification.Refused(MfaVerifyFailureReason.REPLAYED),
        mfa.verify(USER, confirmation));
  }

  @Test
  void scopesVerificationToTheRequestedMethod() throws Exception {
    MfaService mfa = builder().build();
    Secret secret = enroll(mfa);
    List<Secret> recovery = confirm(mfa, secret);
    clock.advance(Duration.ofSeconds(30));
    Secret totp = code(secret);
    assertFalse(mfa.verify(USER, totp, MfaMethod.RECOVERY).valid());
    assertFalse(mfa.verify(USER, recovery.get(0), MfaMethod.TOTP).valid());
    assertEquals(10, store.getRecoveryHashes(USER).size(), "a TOTP-scoped attempt burns nothing");
    assertTrue(mfa.verify(USER, totp, MfaMethod.TOTP).valid());
    assertTrue(mfa.verify(USER, recovery.get(0), MfaMethod.RECOVERY).valid());
  }

  @Test
  void rateLimitsVerifyPerUserAndResetsOnSuccess() throws Exception {
    RateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(2).clock(clock).build();
    MfaService mfa = builder().rateLimiter(limiter).build();
    Secret secret = enroll(mfa);
    List<Secret> recovery = confirm(mfa, secret);
    assertFalse(mfa.verify(USER, Secret.of("nope")).valid());
    assertTrue(mfa.verify(USER, recovery.get(0)).valid());
    assertFalse(mfa.verify(USER, Secret.of("nope")).valid());
    assertFalse(mfa.verify(USER, Secret.of("nope")).valid());
    IdentityException e =
        assertThrows(IdentityException.class, () -> mfa.verify(USER, Secret.of("nope")));
    assertEquals(IdentityErrorCode.RATE_LIMITED, e.code());
    assertEquals("too many MFA attempts", e.getMessage());
    IdentityEvent last = events.get(events.size() - 1);
    assertInstanceOf(IdentityEvent.MfaVerifyRateLimited.class, last);
    assertTrue(((IdentityEvent.MfaVerifyRateLimited) last).enforced());
    assertEquals("mfa.verify.rate_limited", last.type());
    assertFalse(mfa.verify("user-2", Secret.of("nope")).valid(), "the window is per user");
  }

  @Test
  void rateLimitsByDefaultAndLetsLogOnlyThrough() throws Exception {
    MfaService enforcing = builder().build();
    for (int i = 0; i < 10; i++) {
      enforcing.verify(USER, Secret.of("nope"));
    }
    assertThrows(IdentityException.class, () -> enforcing.verify(USER, Secret.of("nope")));
    MfaService logging = builder().protectionMode(ProtectionMode.LOG_ONLY).build();
    for (int i = 0; i < 12; i++) {
      assertFalse(logging.verify(USER, Secret.of("nope")).valid());
    }
    IdentityEvent.MfaVerifyRateLimited limited =
        (IdentityEvent.MfaVerifyRateLimited)
            events.stream()
                .filter(
                    event -> event instanceof IdentityEvent.MfaVerifyRateLimited l && !l.enforced())
                .findFirst()
                .orElseThrow();
    assertTrue(limited.retryAfter().compareTo(Duration.ZERO) > 0);
  }

  @Test
  void ratesLimitConfirmEnrollmentAndResetsOnConfirm() throws Exception {
    RateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(2).clock(clock).build();
    MfaService mfa = builder().rateLimiter(limiter).build();
    Secret secret = enroll(mfa);
    mfa.confirmEnrollment(USER, Secret.of("abc"));
    confirm(mfa, secret);
    mfa.verify(USER, Secret.of("nope"));
    mfa.verify(USER, Secret.of("nope"));
    assertThrows(IdentityException.class, () -> mfa.verify(USER, Secret.of("nope")));
  }

  @Test
  void appliesTotpOptions() throws Exception {
    TotpParams params = new TotpParams(8, 60, TotpAlgorithm.SHA_256);
    MfaService mfa = builder().totp(params).windows(0).recoveryCodeCount(3).build();
    MfaEnrollmentStart start = mfa.startEnrollment(USER, "Acme", "a");
    assertTrue(start.otpauthUri().expose().endsWith("&algorithm=SHA256&digits=8&period=60"));
    Secret first = Secret.of(Totp.generateCode(start.base32(), clock.instant(), params));
    MfaEnrollmentConfirmation confirmation = mfa.confirmEnrollment(USER, first);
    assertTrue(confirmation.confirmed());
    assertEquals(3, confirmation.recoveryCodes().size());
    clock.advance(Duration.ofSeconds(60));
    Secret previous =
        Secret.of(Totp.generateCode(start.base32(), clock.instant().minusSeconds(60), params));
    assertFalse(mfa.verify(USER, previous, MfaMethod.TOTP).valid(), "windows(0) accepts no skew");
    assertTrue(
        mfa.verify(USER, Secret.of(Totp.generateCode(start.base32(), clock.instant(), params)))
            .valid());
    assertTrue(mfa.toString().contains("recoveryCodeCount=3"));
  }

  @Test
  void refusesUnusableConfiguration() {
    MfaService.Builder builder = MfaService.builder(store);
    assertThrows(IllegalArgumentException.class, () -> builder.windows(-1));
    assertThrows(IllegalArgumentException.class, () -> builder.recoveryCodeCount(0));
    assertThrows(
        IdentityException.class,
        () -> builder.build().regenerateRecoveryCodes(USER),
        "regenerating without an active credential is mfa_not_enrolled");
  }

  @Test
  void completesVerificationWhenTheLimiterResetThrows() throws Exception {
    RateLimiter limiter =
        new RateLimiter() {
          @Override
          public RateLimitResult check(String key) {
            return new RateLimitResult(true, 5, clock.instant(), Duration.ZERO);
          }

          @Override
          public void reset(String key) {
            throw new IllegalStateException("down");
          }
        };
    MfaService mfa = builder().rateLimiter(limiter).build();
    Secret secret = enroll(mfa);
    List<Secret> recovery = confirm(mfa, secret);
    clock.advance(Duration.ofSeconds(30));
    assertTrue(mfa.verify(USER, code(secret)).valid());
    assertTrue(mfa.verify(USER, recovery.get(0)).valid());
  }

  @Test
  void neverBurnsARecoveryCodeWhenTheCountReadFails() throws Exception {
    MfaService setup = builder().build();
    List<Secret> recovery = confirm(setup, enroll(setup));
    FailingStore failing = new FailingStore(store);
    failing.failRecoveryRead = true;
    MfaService mfa = MfaService.builder(failing).clock(clock).build();
    assertThrows(IllegalStateException.class, () -> mfa.verify(USER, recovery.get(0)));
    assertEquals(10, store.getRecoveryHashes(USER).size());
  }

  @Test
  void rollsBackActivationWhenStoringRecoveryCodesFails() throws Exception {
    FailingStore failing = new FailingStore(store);
    MfaService mfa = MfaService.builder(failing).clock(clock).build();
    Secret secret = enroll(mfa);
    failing.failRecoveryWrite = true;
    IllegalStateException e =
        assertThrows(IllegalStateException.class, () -> mfa.confirmEnrollment(USER, code(secret)));
    assertEquals("write failed", e.getMessage());
    assertFalse(mfa.isEnrolled(USER));
    assertEquals(MfaEnrollmentStatus.NONE, mfa.enrollmentStatus(USER));
    failing.failRecoveryWrite = false;
    Secret again = enroll(mfa);
    clock.advance(Duration.ofSeconds(30));
    assertTrue(mfa.confirmEnrollment(USER, code(again)).confirmed());
  }

  @Test
  void keepsOldCodesWhenRegenerationFails() throws Exception {
    FailingStore failing = new FailingStore(store);
    MfaService mfa = MfaService.builder(failing).clock(clock).build();
    List<Secret> recovery = confirm(mfa, enroll(mfa));
    failing.failRecoveryWrite = true;
    assertThrows(IllegalStateException.class, () -> mfa.regenerateRecoveryCodes(USER));
    failing.failRecoveryWrite = false;
    assertTrue(mfa.verify(USER, recovery.get(0)).valid());
  }

  @Test
  void aThrowingHookNeverChangesTheAnswer() throws Exception {
    MfaService mfa =
        MfaService.builder(store)
            .clock(clock)
            .onEvent(event -> {
              throw new IllegalStateException("hook down");
            })
            .build();
    List<Secret> recovery = confirm(mfa, enroll(mfa));
    assertTrue(mfa.verify(USER, recovery.get(0)).valid());
  }

  @Test
  void scopesStatePerUser() throws Exception {
    MfaService mfa = builder().build();
    Secret secret = enroll(mfa);
    confirm(mfa, secret);
    assertFalse(mfa.isEnrolled("user-2"));
    clock.advance(Duration.ofSeconds(30));
    assertFalse(mfa.verify("user-2", code(secret)).valid());
  }

  @Test
  void theRecordsCheckThemselves() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new MfaEnrollmentConfirmation(false, List.of(Secret.of("x"))));
    assertThrows(NullPointerException.class, () -> new MfaVerification.Refused(null));
    assertSame(MfaEnrollmentConfirmation.notConfirmed(), MfaEnrollmentConfirmation.notConfirmed());
    assertEquals("totp", MfaMethod.TOTP.value());
    assertEquals("replayed", MfaVerifyFailureReason.REPLAYED.value());
    assertEquals("mfa.enrollment.confirmed", new IdentityEvent.MfaEnrollmentConfirmed("u").type());
  }

  /** Delegates to a store, failing recovery reads or writes on demand. */
  private static final class FailingStore implements MfaStore {
    private final MfaStore inner;
    boolean failRecoveryRead;
    boolean failRecoveryWrite;

    FailingStore(MfaStore inner) {
      this.inner = inner;
    }

    @Override
    public Optional<MfaTotpRecord> getTotp(String userId) throws Exception {
      return inner.getTotp(userId);
    }

    @Override
    public void setPendingTotp(String userId, Secret secretBase32) throws Exception {
      inner.setPendingTotp(userId, secretBase32);
    }

    @Override
    public boolean activateTotp(String userId, Secret secretBase32, long lastStep)
        throws Exception {
      return inner.activateTotp(userId, secretBase32, lastStep);
    }

    @Override
    public void clearTotp(String userId) throws Exception {
      inner.clearTotp(userId);
    }

    @Override
    public boolean advanceLastStep(String userId, long step) throws Exception {
      return inner.advanceLastStep(userId, step);
    }

    @Override
    public List<String> getRecoveryHashes(String userId) throws Exception {
      if (failRecoveryRead) {
        throw new IllegalStateException("read failed");
      }
      return inner.getRecoveryHashes(userId);
    }

    @Override
    public void setRecoveryHashes(String userId, List<String> hashes) throws Exception {
      if (failRecoveryWrite) {
        throw new IllegalStateException("write failed");
      }
      inner.setRecoveryHashes(userId, hashes);
    }

    @Override
    public boolean consumeRecoveryHash(String userId, String hash) throws Exception {
      return inner.consumeRecoveryHash(userId, hash);
    }
  }
}
