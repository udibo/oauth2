package com.udibo.oauth2.bff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.Fixtures;
import com.udibo.oauth2.MemoryAuthRequestStorage;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuthRequestCookieTest {
  private static final Secret SECRET = Secret.of("auth-request-cookie-secret-32-bytes");
  private static final Instant NOW = Instant.parse("2027-01-15T08:00:00Z");

  /** A browser that sends back the cookies the last response set. */
  private static final class Browser {
    private final Map<String, String> cookies = new HashMap<>();

    CookieJar request() {
      StringBuilder header = new StringBuilder();
      cookies.forEach(
          (k, v) -> header.append(header.isEmpty() ? "" : "; ").append(k).append('=').append(v));
      return CookieJar.fromHeaders(
          header.isEmpty() ? HttpHeaders.EMPTY : HttpHeaders.of("cookie", header.toString()));
    }

    void receive(CookieJar jar) {
      for (String set : jar.setCookieHeaders()) {
        String pair = set.substring(0, set.indexOf(';'));
        int eq = pair.indexOf('=');
        if (set.contains("Max-Age=0;")) {
          cookies.remove(pair.substring(0, eq));
        } else {
          cookies.put(pair.substring(0, eq), pair.substring(eq + 1));
        }
      }
    }
  }

  private static AuthRequestRecord record(String verifier, Instant at) {
    return AuthRequestRecord.of(Secret.of(verifier), at);
  }

  @Test
  @SuppressWarnings("unchecked")
  void opensEverySealedValueInTheVector() throws Exception {
    Map<String, Object> vector = Fixtures.vector("bff-auth-request-cookie.json");
    SessionStoresTest.MovingClock clock =
        new SessionStoresTest.MovingClock(Instant.ofEpochMilli((Long) vector.get("now_ms")));
    EncryptedCookieAuthRequestStorage storage =
        EncryptedCookieAuthRequestStorage.builder(Secret.of((String) vector.get("secret")))
            .keyContext((String) vector.get("key_context"))
            .clock(clock)
            .build();
    Map<String, Object> pending = (Map<String, Object>) vector.get("pending");
    for (Map.Entry<String, Object> sealed :
        ((Map<String, Object>) vector.get("sealed")).entrySet()) {
      CookieJar jar =
          CookieJar.fromHeaders(
              HttpHeaders.of("cookie", storage.cookieName() + "=" + sealed.getValue()));
      AuthRequestStorage bound = storage.forRequest(jar);
      for (Map.Entry<String, Object> entry : pending.entrySet()) {
        AuthRequestRecord record = bound.get(entry.getKey());
        assertNotNull(record, sealed.getKey() + " " + entry.getKey());
        assertEquals(
            entry.getValue(),
            EncryptedCookieAuthRequestStorage.recordToJson(record),
            sealed.getKey() + " " + entry.getKey());
      }
      assertNull(bound.get("state-3"));
    }
  }

  @Test
  void keepsPendingSignInsAcrossRequests() throws Exception {
    SessionStoresTest.MovingClock clock = new SessionStoresTest.MovingClock(NOW);
    EncryptedCookieAuthRequestStorage storage =
        EncryptedCookieAuthRequestStorage.builder(SECRET).maxPending(2).clock(clock).build();
    assertEquals("__Host-oauth2_auth_request", storage.cookieName());
    Browser browser = new Browser();
    for (String state : List.of("s1", "s2", "s3")) {
      CookieJar jar = browser.request();
      storage.forRequest(jar).set(state, record("v-" + state, clock.instant()));
      browser.receive(jar);
      clock.advance(Duration.ofSeconds(1));
    }
    CookieJar jar = browser.request();
    AuthRequestStorage bound = storage.forRequest(jar);
    assertNull(bound.get("s1"), "the oldest is dropped past maxPending");
    assertTrue(Secret.same(Secret.of("v-s2"), bound.get("s2").codeVerifier()));
    assertEquals("v-s3", bound.take("s3").codeVerifier().expose());
    assertNull(bound.take("nope"));
    browser.receive(jar);
    jar = browser.request();
    assertNull(storage.forRequest(jar).get("s3"));
    storage.forRequest(jar).delete("s2");
    browser.receive(jar);
    assertTrue(jar.setCookieHeaders().get(0).contains("Max-Age=0"));
    jar = browser.request();
    assertNull(storage.forRequest(jar).get("s2"));
    storage.forRequest(jar).set("s4", record("v", clock.instant()));
    storage.forRequest(jar).clear();
    assertTrue(jar.setCookieHeaders().get(1).startsWith("__Host-oauth2_auth_request=; Max-Age=0"));
    assertTrue(storage.toString().contains("PT10M"));
  }

  @Test
  void dropsExpiredAndForeignValues() throws Exception {
    SessionStoresTest.MovingClock clock = new SessionStoresTest.MovingClock(NOW);
    EncryptedCookieAuthRequestStorage storage =
        EncryptedCookieAuthRequestStorage.builder(SECRET)
            .ttl(Duration.ofMinutes(1))
            .cookie(CookieOptions.DEFAULTS.withName("pending").withSecure(false))
            .clock(clock)
            .build();
    Browser browser = new Browser();
    CookieJar jar = browser.request();
    storage.forRequest(jar).set("s1", record("v", clock.instant()));
    browser.receive(jar);
    assertTrue(
        jar.setCookieHeaders().get(0).contains("Max-Age=60; Path=/; HttpOnly; SameSite=Lax"));
    clock.advance(Duration.ofSeconds(59));
    assertNotNull(storage.forRequest(browser.request()).get("s1"));
    clock.advance(Duration.ofSeconds(1));
    assertNull(storage.forRequest(browser.request()).get("s1"));
    EncryptedCookieAuthRequestStorage other =
        EncryptedCookieAuthRequestStorage.builder(SECRET)
            .keyContext("another-app")
            .cookie(CookieOptions.DEFAULTS.withName("pending").withSecure(false))
            .clock(clock)
            .build();
    clock.advance(Duration.ofSeconds(-30));
    assertNull(other.forRequest(browser.request()).get("s1"));
    for (String value : List.of("", "garbage")) {
      CookieJar raw = CookieJar.fromHeaders(HttpHeaders.of("cookie", "pending=" + value));
      assertNull(storage.forRequest(raw).get("s1"));
    }
  }

  @Test
  void trimsTheCookieToWhatBrowsersKeep() throws Exception {
    EncryptedCookieAuthRequestStorage storage =
        EncryptedCookieAuthRequestStorage.builder(SECRET).maxPending(10).build();
    Browser browser = new Browser();
    String big = "r".repeat(900);
    for (int i = 0; i < 6; i++) {
      CookieJar jar = browser.request();
      AuthRequestRecord rec =
          new AuthRequestRecord(
              Secret.of("v" + i),
              "/" + big,
              null,
              Presence.absent(),
              null,
              null,
              Instant.now().plusMillis(i));
      storage.forRequest(jar).set("s" + i, rec);
      browser.receive(jar);
      String header = jar.setCookieHeaders().get(0);
      assertTrue(header.substring(0, header.indexOf(';')).length() <= 3900);
    }
    AuthRequestStorage bound = storage.forRequest(browser.request());
    assertNotNull(bound.get("s5"), "the request just set is always kept");
    assertNull(bound.get("s0"));
  }

  @Test
  void refusesBadConfiguration() {
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieAuthRequestStorage.builder(SECRET).ttl(Duration.ZERO).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieAuthRequestStorage.builder(SECRET).maxPending(0).build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            EncryptedCookieAuthRequestStorage.builder(SECRET)
                .cookie(CookieOptions.DEFAULTS.withName("__Host-x").withPath("/a"))
                .build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieAuthRequestStorage.builder(Secret.of("short")).build());
  }

  @Test
  void factoriesHandOutStorage() {
    MemoryAuthRequestStorage memory = MemoryAuthRequestStorage.create();
    CookieJar jar = CookieJar.fromHeaders(HttpHeaders.EMPTY);
    assertSame(memory, AuthRequestStorageFactory.of(memory).forRequest(jar));
    AuthRequestStorageFactory shared = AuthRequestStorageFactory.memory();
    assertSame(shared.forRequest(jar), shared.forRequest(jar));
  }

  private static Map<String, Object> json() {
    Map<String, Object> map = new HashMap<>();
    map.put("codeVerifier", "v");
    map.put("createdAt", 1L);
    return map;
  }

  @Test
  void readsRecordsStrictly() {
    assertNotNull(EncryptedCookieAuthRequestStorage.recordFromJson(json()));
    assertNull(EncryptedCookieAuthRequestStorage.recordFromJson("x"));
    for (Map.Entry<String, Object> bad :
        List.<Map.Entry<String, Object>>of(
            Map.entry("codeVerifier", 1L),
            Map.entry("createdAt", "x"),
            Map.entry("returnTo", 1L),
            Map.entry("scope", 1L),
            Map.entry("replacesSession", 1L),
            Map.entry("scopeForwarded", "yes"),
            Map.entry("maxAge", -1L),
            Map.entry("maxAge", "5"),
            Map.entry("maxAge", new BigDecimal("1.5")),
            Map.entry("maxAge", 9_007_199_254_740_992L))) {
      Map<String, Object> map = json();
      map.put(bad.getKey(), bad.getValue());
      assertNull(EncryptedCookieAuthRequestStorage.recordFromJson(map), bad.toString());
    }
    Map<String, Object> noCreated = json();
    noCreated.remove("createdAt");
    assertNull(EncryptedCookieAuthRequestStorage.recordFromJson(noCreated));
    Map<String, Object> whole = json();
    whole.put("maxAge", new BigDecimal("300.0"));
    whole.put("scopeForwarded", true);
    whole.put("replacesSession", "old");
    AuthRequestRecord record = EncryptedCookieAuthRequestStorage.recordFromJson(whole);
    assertEquals(Presence.of(300L), record.maxAge());
    assertEquals("old", record.replacesSession().expose());
  }
}
