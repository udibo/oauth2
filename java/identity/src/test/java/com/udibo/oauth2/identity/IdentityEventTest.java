package com.udibo.oauth2.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.RecordComponent;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class IdentityEventTest {
  private static @Nullable Object sample(Class<?> type) {
    if (type == String.class) {
      return "x";
    }
    if (type == int.class) {
      return 1;
    }
    if (type == boolean.class) {
      return true;
    }
    if (type == Duration.class) {
      return Duration.ofSeconds(1);
    }
    if (type == Instant.class) {
      return Instant.EPOCH;
    }
    if (type == Integer.class) {
      return 1;
    }
    if (type.isEnum()) {
      return type.getEnumConstants()[0];
    }
    throw new AssertionError("no sample for " + type);
  }

  private static Constructor<?> canonical(Class<?> record) throws Exception {
    RecordComponent[] components = record.getRecordComponents();
    Class<?>[] types = new Class<?>[components.length];
    for (int i = 0; i < components.length; i++) {
      types[i] = components[i].getType();
    }
    return record.getDeclaredConstructor(types);
  }

  @Test
  void everyEventHasADistinctTypeAndChecksItsRequiredFields() throws Exception {
    Set<String> types = new HashSet<>();
    for (Class<?> record : IdentityEvent.class.getPermittedSubclasses()) {
      Constructor<?> constructor = canonical(record);
      RecordComponent[] components = record.getRecordComponents();
      Object[] args = new Object[components.length];
      for (int i = 0; i < components.length; i++) {
        args[i] = sample(components[i].getType());
      }
      IdentityEvent event = (IdentityEvent) constructor.newInstance(args);
      assertTrue(types.add(event.type()), "duplicate type " + event.type());
      assertTrue(event.type().matches("[a-z_.]+"), event.type());
      for (int i = 0; i < components.length; i++) {
        if (components[i].getType().isPrimitive()
            || components[i]
                .getAccessor()
                .getAnnotatedReturnType()
                .isAnnotationPresent(Nullable.class)) {
          continue;
        }
        Object[] missing = args.clone();
        missing[i] = null;
        InvocationTargetException thrown =
            assertThrows(InvocationTargetException.class, () -> constructor.newInstance(missing));
        assertTrue(
            thrown.getCause() instanceof NullPointerException,
            record.getSimpleName() + "." + components[i].getName());
      }
    }
    assertEquals(43, types.size());
  }

  @Test
  void reasonEnumsCarryTheirWireNames() {
    List<Class<? extends Enum<?>>> enums =
        List.of(
            SignInFailureReason.class,
            SignInCodeFailureReason.class,
            TokenFailureReason.class,
            PasswordResetFailureReason.class,
            CredentialMintFlow.class,
            DeliveryHookName.class);
    for (Class<? extends Enum<?>> type : enums) {
      for (Enum<?> constant : type.getEnumConstants()) {
        String value;
        try {
          value = (String) type.getMethod("value").invoke(constant);
        } catch (ReflectiveOperationException e) {
          throw new LinkageError(e.getMessage(), e);
        }
        assertFalse(value.isEmpty());
      }
    }
    assertEquals("unknown_identifier", SignInFailureReason.UNKNOWN_IDENTIFIER.value());
    assertEquals("sendSignInCode", DeliveryHookName.SEND_SIGN_IN_CODE.value());
    assertEquals("other_browser", TokenFailureReason.OTHER_BROWSER.value());
    assertEquals("lockout_reset_failed", PasswordResetFailureReason.LOCKOUT_RESET_FAILED.value());
    assertEquals("signin_code", CredentialMintFlow.SIGNIN_CODE.value());
    assertEquals("unknown_email", SignInCodeFailureReason.UNKNOWN_EMAIL.value());
  }

  @Test
  void credentialsCompareByValue() {
    PasswordHashParams params = new PasswordHashParams("pbkdf2-sha256", 600_000);
    PasswordCredential a = new PasswordCredential(Secret.of("h"), Secret.of("s"), params);
    assertTrue(
        a.sameAs(
            new PasswordCredential(
                Secret.of("h"), Secret.of("s"), new PasswordHashParams("pbkdf2-sha256", 600_000))));
    assertFalse(a.sameAs(null));
    assertFalse(a.sameAs(new PasswordCredential(Secret.of("h2"), Secret.of("s"), params)));
    assertFalse(a.sameAs(new PasswordCredential(Secret.of("h"), Secret.of("s2"), params)));
    assertFalse(a.sameAs(new PasswordCredential(Secret.of("h"), Secret.of("s"), null)));
    assertThrows(NullPointerException.class, () -> new ReplaceCredentialBinding(nullSecret()));
    assertEquals("x", new ReplaceCredentialBinding(Secret.of("x")).legacyCredential().expose());
  }

  @SuppressWarnings("NullAway")
  private static Secret nullSecret() {
    return null;
  }

  @Test
  void rateLimiterOverridesBuild() {
    RateLimiter limiter =
        new RateLimiter() {
          @Override
          public RateLimitResult check(String key) {
            throw new UnsupportedOperationException();
          }

          @Override
          public void reset(String key) {}
        };
    IdentityRateLimiters all =
        IdentityRateLimiters.builder()
            .signIn(limiter)
            .passwordReset(limiter)
            .emailVerification(limiter)
            .accountUnlock(limiter)
            .signInLink(limiter)
            .signInCode(limiter)
            .build();
    assertSame(limiter, all.signIn());
    assertSame(limiter, all.passwordReset());
    assertSame(limiter, all.emailVerification());
    assertSame(limiter, all.accountUnlock());
    assertSame(limiter, all.signInLink());
    assertSame(limiter, all.signInCode());
    assertEquals(IdentityRateLimiters.NONE, IdentityRateLimiters.builder().build());
  }
}
