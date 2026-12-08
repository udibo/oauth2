package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class ModelsTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  /** spec/expiry.yaml cases. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> expiryCases() {
    List<Map<String, Object>> cases =
        (List<Map<String, Object>>) Fixtures.spec("expiry.yaml").get("cases");
    assertFalse(cases.isEmpty());
    return cases.stream()
        .map(c ->
            DynamicTest.dynamicTest(
                c.toString(),
                () -> {
                  Instant now = Instant.ofEpochMilli(((Number) c.get("now_ms")).longValue());
                  Duration skew =
                      Duration.ofSeconds(((Number) c.getOrDefault("skew_seconds", 0)).longValue());
                  boolean expired = (Boolean) c.get("expired");
                  switch ((String) c.get("kind")) {
                    case "jwt" -> {
                      Presence<Object> exp;
                      if (!c.containsKey("exp")) {
                        exp = Presence.absent();
                      } else if (c.get("exp") == null) {
                        exp = Presence.ofNull();
                      } else {
                        exp = Presence.of(c.get("exp"));
                      }
                      boolean required = (Boolean) c.getOrDefault("required", true);
                      assertEquals(expired, Expiry.isJwtExpired(exp, required, now, skew));
                    }
                    case "stored" -> {
                      Instant at =
                          Instant.ofEpochMilli(((Number) c.get("expires_at_ms")).longValue());
                      assertEquals(expired, Expiry.isStoredExpired(at, now, skew));
                    }
                    default -> throw new AssertionError("unknown kind " + c.get("kind"));
                  }
                }));
  }

  @Test
  void expiryEdges() {
    Instant now = Instant.ofEpochSecond(1000);
    // Every Java number type reads as its exact value; only 120 is before now.
    for (Object exp :
        List.<Object>of(
            1001L, 1001, (short) 1001, (byte) 120, new BigInteger("1001"), 1000.5d, 1000.5f)) {
      assertEquals(
          exp instanceof Byte,
          Expiry.isJwtExpired(Presence.of(exp), true, now, Duration.ZERO),
          exp.toString());
    }
    assertTrue(
        Expiry.isJwtExpired(Presence.of(Double.POSITIVE_INFINITY), true, now, Duration.ZERO));
    assertTrue(Expiry.isJwtExpired(Presence.of(Float.NaN), true, now, Duration.ZERO));
    assertTrue(Expiry.isJwtExpired(Presence.of(true), true, now, Duration.ZERO));
    assertFalse(
        Expiry.isJwtExpired(Presence.of(new BigDecimal("1e400")), true, now, Duration.ZERO));
    assertFalse(Expiry.isStoredExpired(null, now, Duration.ZERO));
    assertTrue(Expiry.isStoredExpired(Instant.MAX, now, Duration.ZERO));
    assertTrue(Expiry.isStoredExpired(now, now, Duration.ofSeconds(Long.MAX_VALUE / 1000)));
    Clock clock = Clock.fixed(Instant.ofEpochMilli(-1), ZoneOffset.UTC);
    assertEquals(-1, Expiry.epochSeconds(clock));
    assertEquals(1, Expiry.epochSeconds(Clock.fixed(Instant.ofEpochMilli(1999), ZoneOffset.UTC)));
  }

  @Test
  void clientDefaultsAreTheSafeChoice() {
    Client client = new App("app");
    assertEquals(Set.of(), client.grants());
    assertEquals(List.of(), client.redirectUris());
    assertEquals(List.of(), client.postLogoutRedirectUris());
    assertFalse(client.dpopBoundAccessTokens());
    assertEquals(AccessTokenFormat.JWT, client.accessTokenFormat());
    assertEquals("opaque", AccessTokenFormat.OPAQUE.value());
    assertEquals(Optional.empty(), new Member("u").username());
  }

  @Test
  void subjectsAreDisjoint() {
    assertEquals("app", Client.subject(new App("app"), null));
    assertEquals("user-1", Client.subject(new App("app"), new Member("user-1")));
    assertThrows(
        IllegalArgumentException.class, () -> Client.subject(new App("app"), new Member("app")));
    assertThrows(IllegalArgumentException.class, () -> Client.subject(new App(""), null));
    assertThrows(
        IllegalArgumentException.class, () -> Client.subject(new App("app"), new Member("")));
  }

  @Test
  void clientCredentials() {
    ClientCredentials credentials = new ClientCredentials("app", Secret.of("s3cr3t"));
    assertFalse(credentials.toString().contains("s3cr3t"));
    assertEquals("app", new ClientCredentials("app", null).clientId());
    assertThrows(IllegalArgumentException.class, () -> new ClientCredentials("", null));
  }
}
