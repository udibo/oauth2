package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class IdentityExceptionTest {
  /** Every code and status in spec/identity.yaml, in order, and nothing else. */
  @Test
  @SuppressWarnings("unchecked")
  void codesMatchTheSpec() {
    List<Map<String, Object>> errors =
        (List<Map<String, Object>>) Fixtures.spec("identity.yaml").get("errors");
    assertEquals(
        errors.stream().map(e -> e.get("code") + "=" + e.get("status")).toList(),
        Arrays.stream(IdentityErrorCode.values()).map(c -> c.value() + "=" + c.status()).toList());
    for (IdentityErrorCode code : IdentityErrorCode.values()) {
      assertEquals(Optional.of(code), IdentityErrorCode.fromValue(code.value()));
      assertEquals(code.value(), code.toString());
    }
    assertEquals(Optional.empty(), IdentityErrorCode.fromValue("unexpected"));
  }

  @Test
  void carriesItsCodeStatusMessageAndCause() {
    IdentityException plain = new IdentityException(IdentityErrorCode.IDENTIFIER_TAKEN);
    assertEquals("identifier_taken", plain.getMessage());
    assertEquals(409, plain.status());
    assertEquals(Optional.empty(), plain.retryAfter());

    IdentityException message = new IdentityException(IdentityErrorCode.WEAK_PASSWORD, "too short");
    assertEquals("too short", message.getMessage());
    assertEquals(IdentityErrorCode.WEAK_PASSWORD, message.code());

    RuntimeException cause = new RuntimeException("smtp");
    IdentityException caused = new IdentityException(IdentityErrorCode.INVALID_TOKEN, null, cause);
    assertEquals("invalid_token", caused.getMessage());
    assertSame(cause, caused.getCause());

    IdentityException limited = IdentityException.rateLimited(Duration.ofSeconds(30));
    assertEquals(IdentityErrorCode.RATE_LIMITED, limited.code());
    assertEquals(429, limited.status());
    assertEquals(Optional.of(Duration.ofSeconds(30)), limited.retryAfter());
  }

  @Test
  void refusesAMissingCode() {
    assertThrows(NullPointerException.class, () -> new IdentityException(null));
    assertThrows(NullPointerException.class, () -> IdentityException.rateLimited(null));
  }

  /** An identity error wrapped in another exception is not matched by its code. */
  @Test
  void matchesOnlyTheOutermostException() {
    Exception wrapped =
        new IllegalStateException(new IdentityException(IdentityErrorCode.CAPTCHA_FAILED));
    assertTrue(!(wrapped instanceof IdentityException));
    assertTrue(wrapped.getCause() instanceof IdentityException);
  }
}
