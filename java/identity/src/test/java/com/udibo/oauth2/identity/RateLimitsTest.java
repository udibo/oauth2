package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class RateLimitsTest {
  private static final Instant RESET = Instant.parse("2026-01-01T00:15:00Z");

  interface Check {
    RateLimitResult check(String key) throws Exception;
  }

  private static RateLimiter limiter(Check check) {
    return new RateLimiter() {
      @Override
      public RateLimitResult check(String key) throws Exception {
        return check.check(key);
      }

      @Override
      public void reset(String key) {}
    };
  }

  private static RateLimitResult blocked(Duration retryAfter) {
    return new RateLimitResult(false, 0, RESET, retryAfter);
  }

  @Test
  void aWindowAtTheLargestDurationSaturatesInsteadOfOverflowing() throws Exception {
    Instant now = Instant.parse("2026-01-01T00:00:00Z");
    MemoryRateLimitStore store = new MemoryRateLimitStore();
    RateLimitWindow window =
        store.increment("k", Duration.ofSeconds(Long.MAX_VALUE, 999_999_999), now);
    assertEquals(new RateLimitWindow(1, Instant.MAX), window);
    assertEquals(
        2,
        store
            .increment("k", Duration.ofSeconds(Long.MAX_VALUE), now.plus(Duration.ofDays(3650)))
            .count());
  }

  @Test
  void isANoOpWithoutALimiter() throws Exception {
    assertNull(RateLimits.enforce(null, "k", "m", ProtectionMode.ENFORCE));
  }

  @Test
  void consultsTheLimiterUnderTheKey() throws Exception {
    List<String> keys = new ArrayList<>();
    RateLimiter limiter =
        limiter(key -> {
          keys.add(key);
          return new RateLimitResult(true, 3, RESET, Duration.ZERO);
        });
    assertNull(RateLimits.enforce(limiter, "signin:a", "m", ProtectionMode.ENFORCE));
    assertEquals(List.of("signin:a"), keys);
  }

  @Test
  void throwsRateLimitedWithTheRetryAfterOnceItBlocks() {
    RateLimiter limiter = limiter(key -> blocked(Duration.ofSeconds(42)));
    IdentityException e =
        assertThrows(
            IdentityException.class,
            () -> RateLimits.enforce(limiter, "k", "too many", ProtectionMode.ENFORCE));
    assertEquals(IdentityErrorCode.RATE_LIMITED, e.code());
    assertEquals("too many", e.getMessage());
    assertEquals(Duration.ofSeconds(42), e.retryAfter().orElseThrow());
  }

  @Test
  void answersTheBlockWithoutThrowingInLogOnlyMode() throws Exception {
    RateLimitResult result = blocked(Duration.ofSeconds(5));
    assertSame(
        result, RateLimits.enforce(limiter(key -> result), "k", "m", ProtectionMode.LOG_ONLY));
  }

  @Test
  void trapsAThrowingCheckAsRateLimitedUnderEnforcement() {
    IllegalStateException boom = new IllegalStateException("down");
    RateLimiter limiter =
        limiter(key -> {
          throw boom;
        });
    IdentityException e =
        assertThrows(
            IdentityException.class,
            () -> RateLimits.enforce(limiter, "k", "too many", ProtectionMode.ENFORCE));
    assertEquals(IdentityErrorCode.RATE_LIMITED, e.code());
    assertSame(boom, e.getCause());
  }

  @Test
  void letsTheAttemptThroughWhenTheCheckThrowsInLogOnlyMode() throws Exception {
    RateLimiter limiter =
        limiter(key -> {
          throw new IllegalStateException("down");
        });
    assertNull(RateLimits.enforce(limiter, "k", "m", ProtectionMode.LOG_ONLY));
  }

  @Test
  void preservesAnIdentityExceptionTheLimiterThrows() {
    IdentityException own = new IdentityException(IdentityErrorCode.INVALID_TOKEN);
    RateLimiter limiter =
        limiter(key -> {
          throw own;
        });
    for (ProtectionMode mode : ProtectionMode.values()) {
      assertSame(
          own,
          assertThrows(IdentityException.class, () -> RateLimits.enforce(limiter, "k", "m", mode)));
    }
  }

  @Test
  void rethrowsAnInterrupt() {
    RateLimiter limiter =
        limiter(key -> {
          throw new InterruptedException();
        });
    assertThrows(
        InterruptedException.class,
        () -> RateLimits.enforce(limiter, "k", "m", ProtectionMode.LOG_ONLY));
  }

  @Test
  void recordsCheckTheirFields() {
    assertThrows(IllegalArgumentException.class, () -> new RateLimitWindow(0, RESET));
    assertThrows(
        IllegalArgumentException.class, () -> new RateLimitResult(true, -1, RESET, Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> new RateLimitResult(true, 0, RESET, Duration.ofSeconds(-1)));
    assertTrue(new RateLimitResult(true, 0, RESET, Duration.ZERO).allowed());
  }
}
