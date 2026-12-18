package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.EmailOtpService;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.OtpRecord;
import com.udibo.oauth2.identity.ProtectionMode;
import com.udibo.oauth2.identity.RateLimitResult;
import com.udibo.oauth2.identity.RateLimiter;
import com.udibo.oauth2.identity.RequestedOtp;
import com.udibo.oauth2.identity.VerifyOtpResult;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

class EmailOtpServiceTest {
  private static final String EMAIL = "a@b.co";
  private static final String PURPOSE = "signin";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryOtpStore store = new MemoryOtpStore();

  private record Delivered(Secret code, Instant expiresAt, String id) {}

  private final List<Delivered> delivered = new ArrayList<>();

  private EmailOtpService service() {
    return EmailOtpService.builder(store).clock(clock).build();
  }

  private RequestedOtp request(EmailOtpService service, String email, String purpose)
      throws Exception {
    return service.request(
        email, purpose, (code, expiresAt, id) -> delivered.add(new Delivered(code, expiresAt, id)));
  }

  private Secret lastCode() {
    return delivered.get(delivered.size() - 1).code();
  }

  @Test
  void deliversANumericCodeOfTheConfiguredLength() throws Exception {
    EmailOtpService service = EmailOtpService.builder(store).digits(8).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    assertTrue(lastCode().expose().matches("\\d{8}"));
  }

  @Test
  void defaultsToSixDigitsAndATenMinuteLifetime() throws Exception {
    RequestedOtp requested = request(service(), EMAIL, PURPOSE);
    assertTrue(lastCode().expose().matches("\\d{6}"));
    assertEquals(clock.instant().plus(Duration.ofMinutes(10)), requested.expiresAt());
    assertEquals(requested.expiresAt(), delivered.get(0).expiresAt());
    assertEquals(requested.id(), delivered.get(0).id());
  }

  @Test
  void storesOnlyAHashOfTheCode() throws Exception {
    request(service(), EMAIL, PURPOSE);
    OtpRecord record = store.findActive(EMAIL, PURPOSE).orElseThrow();
    assertFalse(record.codeHash().matches(lastCode()));
    assertEquals(64, record.codeHash().expose().length());
    assertEquals(5, record.maxAttempts());
    assertFalse(record.toString().contains(record.codeHash().expose()));
  }

  @Test
  void verifiesTheRightCodeOnce() throws Exception {
    EmailOtpService service = service();
    request(service, EMAIL, PURPOSE);
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, lastCode()));
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, lastCode()));
  }

  @Test
  void bindsAnAccountCodeToItsIssuanceTimeSubject() throws Exception {
    EmailOtpService service = service();
    service.request(
        EMAIL,
        PURPOSE,
        "account-a",
        (code, expiresAt, id) -> delivered.add(new Delivered(code, expiresAt, id)));
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, "account-b", lastCode()));
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, "account-a", lastCode()));
  }

  @Test
  void toleratesWhitespaceInTheSubmittedCode() throws Exception {
    EmailOtpService service = service();
    request(service, EMAIL, PURPOSE);
    String code = lastCode().expose();
    Secret spaced = Secret.of(" " + code.substring(0, 3) + " " + code.substring(3) + "\n");
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, spaced));
  }

  @Test
  void rejectsWrongCodesOtherEmailsAndUnknownEmails() throws Exception {
    EmailOtpService service = service();
    request(service, EMAIL, PURPOSE);
    Secret code = lastCode();
    String wrong = code.expose().equals("000000") ? "111111" : "000000";
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, Secret.of(wrong)));
    assertEquals(VerifyOtpResult.INVALID, service.verify("x@b.co", PURPOSE, code));
    assertEquals(VerifyOtpResult.INVALID, service.verify("nobody@b.co", PURPOSE, code));
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, "step-up", code));
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, code));
  }

  @Test
  void missingAndLiveRecordsEachReserveOneStoreAttempt() throws Exception {
    MemoryOtpStore backing = new MemoryOtpStore();
    List<String> attempted = new ArrayList<>();
    RecordingStore recording = new RecordingStore(backing, attempted);
    EmailOtpService service = EmailOtpService.builder(recording).clock(clock).build();
    RequestedOtp requested = request(service, EMAIL, PURPOSE);

    assertEquals(
        VerifyOtpResult.INVALID, service.verify("ghost@b.co", PURPOSE, Secret.of("123456")));
    assertEquals(1, attempted.size());
    assertNotEquals(requested.id(), attempted.get(0));
    assertEquals(0, backing.findActive(EMAIL, PURPOSE).orElseThrow().attempts());

    Secret code = lastCode();
    Secret wrong = Secret.of(code.expose().equals("000000") ? "111111" : "000000");
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, wrong));
    assertEquals(2, attempted.size());
    assertEquals(requested.id(), attempted.get(1));
    assertEquals(1, backing.findActive(EMAIL, PURPOSE).orElseThrow().attempts());
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, code));
  }

  @Test
  void locksTheCodeWhenTheBudgetIsSpentThenReportsInvalid() throws Exception {
    EmailOtpService service = EmailOtpService.builder(store).maxAttempts(2).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    Secret code = lastCode();
    Secret wrong = Secret.of(code.expose().equals("000000") ? "111111" : "000000");
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, wrong));
    assertEquals(VerifyOtpResult.LOCKED, service.verify(EMAIL, PURPOSE, wrong));
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, code));
  }

  @Test
  void acceptsTheRightCodeOnTheLastBudgetedAttempt() throws Exception {
    EmailOtpService service = EmailOtpService.builder(store).maxAttempts(2).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    Secret code = lastCode();
    Secret wrong = Secret.of(code.expose().equals("000000") ? "111111" : "000000");
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, wrong));
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, code));
  }

  @Test
  void locksARecordWhoseCountIsAlreadyPastTheBudget() throws Exception {
    EmailOtpService service = EmailOtpService.builder(store).maxAttempts(1).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    OtpRecord record = store.findActive(EMAIL, PURPOSE).orElseThrow();
    store.recordAttempt(record.id());
    assertEquals(VerifyOtpResult.LOCKED, service.verify(EMAIL, PURPOSE, lastCode()));
    assertTrue(store.findActive(EMAIL, PURPOSE).isEmpty());
  }

  @Test
  void boundsConcurrentWrongGuessesToTheBudget() throws Exception {
    EmailOtpService service = EmailOtpService.builder(store).maxAttempts(3).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    Secret code = lastCode();
    int callers = 8;
    CountDownLatch go = new CountDownLatch(1);
    List<Future<VerifyOtpResult>> futures = new ArrayList<>();
    try (ExecutorService pool = Executors.newFixedThreadPool(callers)) {
      for (int i = 0; i < callers; i++) {
        String guess = String.format("%06d", (Integer.parseInt(code.expose()) + 1 + i) % 1_000_000);
        Callable<VerifyOtpResult> call =
            () -> {
              go.await();
              return service.verify(EMAIL, PURPOSE, Secret.of(guess));
            };
        futures.add(pool.submit(call));
      }
      go.countDown();
      long locked = 0;
      for (Future<VerifyOtpResult> future : futures) {
        if (future.get() == VerifyOtpResult.LOCKED) {
          locked++;
        }
      }
      assertTrue(locked >= 1, "the guess that spends the budget reports locked");
    }
    assertEquals(
        VerifyOtpResult.INVALID,
        service.verify(EMAIL, PURPOSE, code),
        "the budget must be spent: the real code no longer works");
  }

  @Test
  void reportsExpiredForACodePastItsLifetime() throws Exception {
    EmailOtpService service =
        EmailOtpService.builder(store).ttl(Duration.ofMinutes(1)).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    clock.advance(Duration.ofMinutes(1));
    assertEquals(VerifyOtpResult.EXPIRED, service.verify(EMAIL, PURPOSE, lastCode()));
  }

  @Test
  void reRequestingInvalidatesThePriorCode() throws Exception {
    EmailOtpService service = service();
    request(service, EMAIL, PURPOSE);
    Secret first = lastCode();
    clock.advance(Duration.ofSeconds(1));
    request(service, EMAIL, PURPOSE);
    Secret second = lastCode();
    if (!first.matches(second)) {
      assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, first));
    }
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, second));
  }

  @Test
  void invalidateDropsTheActiveCodeForThePairOnly() throws Exception {
    EmailOtpService service = service();
    request(service, EMAIL, PURPOSE);
    Secret mine = lastCode();
    request(service, EMAIL, "step-up");
    Secret stepUp = lastCode();
    service.invalidate("A@B.CO", PURPOSE);
    assertEquals(VerifyOtpResult.INVALID, service.verify(EMAIL, PURPOSE, mine));
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, "step-up", stepUp));
    service.invalidate(EMAIL, PURPOSE);
  }

  @Test
  void invalidateCodeDropsOneCodeByIdAndSparesANewerOne() throws Exception {
    EmailOtpService requester =
        EmailOtpService.builder(new KeepingStore(store)).clock(clock).build();
    RequestedOtp older = request(requester, EMAIL, PURPOSE);
    clock.advance(Duration.ofSeconds(1));
    request(requester, EMAIL, PURPOSE);
    Secret newer = lastCode();
    EmailOtpService service = service();
    service.invalidateCode(older.id());
    service.invalidateCode("unknown");
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, newer));
  }

  @Test
  void issuesADifferentCodePerRequest() throws Exception {
    EmailOtpService service = service();
    for (int i = 0; i < 5; i++) {
      request(service, EMAIL, PURPOSE);
    }
    assertTrue(delivered.stream().map(d -> d.code().expose()).distinct().count() > 1);
    assertNotEquals(delivered.get(0).id(), delivered.get(1).id());
  }

  @Test
  void throttlesRequestsPerPurposeAndEmail() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(1).clock(clock).build();
    EmailOtpService service =
        EmailOtpService.builder(store).rateLimiter(limiter).clock(clock).build();
    request(service, EMAIL, PURPOSE);
    IdentityException e =
        assertThrows(IdentityException.class, () -> request(service, "A@b.CO ", PURPOSE));
    assertEquals(IdentityErrorCode.RATE_LIMITED, e.code());
    assertEquals("too many code requests", e.getMessage());
    assertTrue(e.retryAfter().isPresent());
    assertEquals(1, delivered.size(), "nothing is delivered when refused");
    request(service, EMAIL, "step-up");
  }

  @Test
  void logOnlyModeNeverBlocks() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(1).clock(clock).build();
    EmailOtpService service =
        EmailOtpService.builder(store)
            .rateLimiter(limiter)
            .protectionMode(ProtectionMode.LOG_ONLY)
            .clock(clock)
            .build();
    request(service, EMAIL, PURPOSE);
    request(service, EMAIL, PURPOSE);
    assertEquals(2, delivered.size());
  }

  @Test
  void checksTheLimiterUnderTheSharedRateKey() throws Exception {
    List<String> keys = new ArrayList<>();
    RateLimiter limiter =
        new RateLimiter() {
          @Override
          public RateLimitResult check(String key) {
            keys.add(key);
            return new RateLimitResult(true, 1, clock.instant(), Duration.ZERO);
          }

          @Override
          public void reset(String key) {}
        };
    EmailOtpService service =
        EmailOtpService.builder(store).rateLimiter(limiter).clock(clock).build();
    request(service, " User@Example.COM", PURPOSE);
    assertEquals(List.of("otp:signin:user@example.com"), keys);
    assertEquals(
        "otp:signin:user@example.com", EmailOtpService.rateKey(PURPOSE, "USER@example.com "));
  }

  @Test
  void treatsCasingVariantsAsOneMailbox() throws Exception {
    EmailOtpService service = service();
    request(service, "User@Example.com", PURPOSE);
    assertEquals(VerifyOtpResult.SUCCESS, service.verify("user@EXAMPLE.com", PURPOSE, lastCode()));
  }

  @Test
  void failsClosedWhenTheLimiterThrowsUnderEnforcement() {
    RateLimiter broken =
        new RateLimiter() {
          @Override
          public RateLimitResult check(String key) {
            throw new IllegalStateException("down");
          }

          @Override
          public void reset(String key) {}
        };
    EmailOtpService service =
        EmailOtpService.builder(store).rateLimiter(broken).clock(clock).build();
    IdentityException e =
        assertThrows(IdentityException.class, () -> request(service, EMAIL, PURPOSE));
    assertEquals(IdentityErrorCode.RATE_LIMITED, e.code());
    assertTrue(delivered.isEmpty());
  }

  @Test
  void refusesBadOptions() {
    EmailOtpService.Builder builder = EmailOtpService.builder(store);
    assertThrows(IllegalArgumentException.class, () -> builder.digits(0));
    assertThrows(IllegalArgumentException.class, () -> builder.ttl(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> builder.ttl(Duration.ofSeconds(-1)));
    assertThrows(IllegalArgumentException.class, () -> builder.maxAttempts(0));
    assertEquals(
        "EmailOtpService[digits=6, ttl=PT10M, maxAttempts=5, protectionMode=ENFORCE]",
        builder.build().toString());
    Instant now = clock.instant();
    Secret hash = Secret.of("h");
    assertThrows(
        IllegalArgumentException.class,
        () -> new OtpRecord("i", EMAIL, PURPOSE, hash, now, -1, 1, now));
    assertThrows(
        IllegalArgumentException.class,
        () -> new OtpRecord("i", EMAIL, PURPOSE, hash, now, 0, 0, now));
    assertEquals("success", VerifyOtpResult.SUCCESS.value());
  }

  /** Records attempt ids while forwarding every operation to an in-memory store. */
  private record RecordingStore(MemoryOtpStore inner, List<String> attempted)
      implements com.udibo.oauth2.identity.OtpStore {
    @Override
    public void create(OtpRecord record) {
      inner.create(record);
    }

    @Override
    public java.util.Optional<OtpRecord> findActive(String email, String purpose) {
      return inner.findActive(email, purpose);
    }

    @Override
    public int recordAttempt(String id) {
      attempted.add(id);
      return inner.recordAttempt(id);
    }

    @Override
    public boolean consume(String id) {
      return inner.consume(id);
    }

    @Override
    public void invalidateById(String id) {
      inner.invalidateById(id);
    }

    @Override
    public void invalidate(String email, String purpose) {
      inner.invalidate(email, purpose);
    }
  }

  /** Forwards to a store but keeps earlier codes active on a new request. */
  private record KeepingStore(MemoryOtpStore inner) implements com.udibo.oauth2.identity.OtpStore {
    @Override
    public void create(OtpRecord record) {
      inner.create(record);
    }

    @Override
    public java.util.Optional<OtpRecord> findActive(String email, String purpose) {
      return inner.findActive(email, purpose);
    }

    @Override
    public int recordAttempt(String id) {
      return inner.recordAttempt(id);
    }

    @Override
    public boolean consume(String id) {
      return inner.consume(id);
    }

    @Override
    public void invalidateById(String id) {
      inner.invalidateById(id);
    }

    @Override
    public void invalidate(String email, String purpose) {}
  }
}
