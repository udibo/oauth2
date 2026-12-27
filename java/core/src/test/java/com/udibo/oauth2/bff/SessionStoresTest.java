package com.udibo.oauth2.bff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Fixtures;
import com.udibo.oauth2.MovingClock;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class SessionStoresTest {
  private static final Secret SECRET = Secret.of("session-store-test-secret-32-bytes!");
  private static final Instant NOW = Instant.parse("2027-01-15T08:00:00Z");

  private static SessionData session(String refresh) {
    ClientToken tokens =
        new ClientToken(
            Secret.of("access-1"),
            "Bearer",
            Secret.of(refresh),
            Secret.of("id-1"),
            Scope.parse("openid profile"),
            NOW.plusSeconds(3600));
    return SessionData.of(tokens, NOW).withUser(Map.of("sub", "u1")).withSid(Secret.of("op-1"));
  }

  @Test
  void heldSessionIdsAreRedactedAndStoredExplicitly() {
    Secret sid = Secret.of("private-session-id");
    SessionData data = session("r").withSid(sid).withUser(Map.of("sid", sid.expose()));
    LogoutCriteria criteria = new LogoutCriteria(null, sid);
    assertFalse(data.toString().contains(sid.expose()));
    assertFalse(criteria.toString().contains(sid.expose()));
    var saved = SessionJson.write(data);
    assertEquals(sid.expose(), saved.get("sid"));
    SessionData restored = SessionJson.read(saved);
    assertNotNull(restored);
    assertTrue(criteria.matches(restored));
    saved.put("sid", Secret.PLACEHOLDER);
    assertNull(SessionJson.read(saved));
  }

  @Test
  @SuppressWarnings("unchecked")
  void opensEverySealedSessionInTheVector() {
    Map<String, Object> vector = Fixtures.vector("bff-session-cookie.json");
    MovingClock clock = new MovingClock(Instant.ofEpochMilli((Long) vector.get("now_ms")));
    EncryptedCookieSessionStore store =
        EncryptedCookieSessionStore.builder(Secret.of((String) vector.get("secret")))
            .keyContext((String) vector.get("key_context"))
            .clock(clock)
            .build();
    Map<String, Object> sealed = (Map<String, Object>) vector.get("sealed");
    assertEquals(3, sealed.size());
    for (Map.Entry<String, Object> entry : sealed.entrySet()) {
      SessionData data = store.read((String) entry.getValue());
      assertNotNull(data, entry.getKey());
      assertEquals(vector.get("session"), SessionJson.write(data), entry.getKey());
    }
    Map<String, Object> minimal = (Map<String, Object>) vector.get("sealed_minimal");
    for (Map.Entry<String, Object> entry : minimal.entrySet()) {
      SessionData data = store.read((String) entry.getValue());
      assertNotNull(data, entry.getKey());
      assertEquals(vector.get("minimal"), SessionJson.write(data), entry.getKey());
    }
    Map<String, Object> upgrade = (Map<String, Object>) vector.get("sealed_upgrade");
    for (Map.Entry<String, Object> entry : upgrade.entrySet()) {
      String cookie = (String) entry.getValue();
      SessionData data = store.read(cookie);
      assertNotNull(data, entry.getKey());
      SessionData renewed = store.read(store.update(cookie, data));
      assertNotNull(renewed, entry.getKey());
      assertEquals(vector.get("upgrade"), SessionJson.write(renewed), entry.getKey());
    }
    SessionData reread = store.read(store.create(store.read((String) sealed.get("rust"))));
    assertNotNull(reread);
    assertEquals(vector.get("session"), SessionJson.write(reread));
  }

  @Test
  void rotatesSecretsAndBindsTheKeyContext() {
    Secret next = Secret.of("the-next-session-secret-32-bytes!!");
    EncryptedCookieSessionStore old = EncryptedCookieSessionStore.builder(SECRET).build();
    String cookie = old.create(session("r-1"));
    EncryptedCookieSessionStore rotated =
        EncryptedCookieSessionStore.builder(next).previousSecret(SECRET).build();
    SessionData opened = rotated.read(cookie);
    assertNotNull(opened);
    assertTrue(Secret.same(Secret.of("r-1"), opened.refreshToken()));
    assertNull(EncryptedCookieSessionStore.builder(next).build().read(cookie));
    assertNull(old.read(rotated.update(cookie, session("r-2"))));
    EncryptedCookieSessionStore scoped =
        EncryptedCookieSessionStore.builder(SECRET).keyContext("https://a.example").build();
    assertNull(scoped.read(cookie));
    assertNull(
        EncryptedCookieSessionStore.builder(SECRET)
            .keyContext("https://b.example")
            .build()
            .read(scoped.create(session("r-1"))));
    scoped.destroy(cookie);
    assertTrue(scoped.toString().contains("keys=1"));
    assertFalse(scoped.toString().contains(SECRET.expose()));
  }

  private static SessionData withIdToken(int length) {
    ClientToken tokens =
        new ClientToken(
            Secret.of("access-1"),
            "Bearer",
            Secret.of("r-1"),
            Secret.of("i".repeat(length)),
            null,
            NOW.plusSeconds(3600));
    return SessionData.of(tokens, NOW)
        .withUser(Map.of("sub", "u1"))
        .withSub("u1")
        .withIss("https://op.example");
  }

  @Test
  void keepsAnIdTokenThatFits() {
    EncryptedCookieSessionStore store = EncryptedCookieSessionStore.builder(SECRET).build();
    SessionData data = withIdToken(900);
    SessionData opened = store.read(store.update("previous", data));
    assertNotNull(opened);
    assertEquals(SessionJson.write(data), SessionJson.write(opened));
  }

  @Test
  void keepsTheClaimsButNotAnIdTokenThatWouldNotFit() {
    EncryptedCookieSessionStore store = EncryptedCookieSessionStore.builder(SECRET).build();
    String sealed = store.create(withIdToken(4000));
    assertTrue(sealed.length() < 1000, String.valueOf(sealed.length()));
    SessionData opened = store.read(sealed);
    assertNotNull(opened);
    assertNull(opened.tokens().idToken());
    assertEquals("u1", opened.sub());
    assertEquals("https://op.example", opened.iss());
    assertEquals(Map.of("sub", "u1"), opened.user());
  }

  @Test
  void keepsTheIdTokenUpToA3800CharacterCookie() {
    EncryptedCookieSessionStore store = EncryptedCookieSessionStore.builder(SECRET).build();
    String kept = null;
    for (int length = 2400; length < 3000; length++) {
      String sealed = store.create(withIdToken(length));
      SessionData opened = store.read(sealed);
      assertNotNull(opened);
      if (opened.tokens().idToken() == null) {
        assertNotNull(kept, "dropped the ID token at the first length tried");
        assertTrue(kept.length() > 3790 && kept.length() <= 3800, String.valueOf(kept.length()));
        return;
      }
      kept = sealed;
    }
    throw new AssertionError("never dropped the ID token");
  }

  @Test
  void expiresSealedSessionsAfterTheMaxAge() {
    MovingClock clock = new MovingClock(NOW);
    EncryptedCookieSessionStore store =
        EncryptedCookieSessionStore.builder(SECRET)
            .maxAge(Duration.ofMinutes(5))
            .clock(clock)
            .build();
    assertEquals(Optional.of(Duration.ofMinutes(5)), SessionStore.maxAgeOf(store));
    assertEquals(
        SessionStore.DEFAULT_SESSION_MAX_AGE,
        EncryptedCookieSessionStore.builder(SECRET).build().maxAge());
    String cookie = store.create(session("r-1"));
    clock.advance(Duration.ofMinutes(5));
    assertNotNull(store.read(cookie));
    clock.advance(Duration.ofMillis(1));
    assertNull(store.read(cookie));
  }

  @Test
  void refusesWeakConfiguration() {
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(Secret.of("short")).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).previousSecret(Secret.of("x")).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).keyContext("").build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).keyContext("a\uD800b").build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).keyContext("\uDC00").build());
    EncryptedCookieSessionStore.builder(SECRET).keyContext("emoji 😀").build();
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).keyContext("x".repeat(1000)).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).maxAge(Duration.ZERO).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> EncryptedCookieSessionStore.builder(SECRET).maxAge(Duration.ofSeconds(-1)).build());
    assertThrows(IllegalArgumentException.class, () -> CookieKeys.derive(List.of(), "x", null));
  }

  private static String sealRaw(String json) {
    SealKey key =
        CookieKeys.derive(List.of(SECRET), CookieKeys.SESSION_COOKIE_KEY_INFO, null).get(0);
    return Seal.seal(key, json.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void readsOnlyTheShapeItSeals() {
    EncryptedCookieSessionStore store =
        EncryptedCookieSessionStore.builder(SECRET).clock(new MovingClock(NOW)).build();
    long now = NOW.toEpochMilli();
    String good =
        "{\"accessToken\":\"a\",\"tokenType\":\"Bearer\"},\"createdAt\":"
            + now
            + ",\"updatedAt\":"
            + now;
    assertNotNull(
        store.read(sealRaw("{\"issuedAt\":" + now + ",\"data\":{\"tokens\":" + good + "}}")));
    for (String body :
        new String[] {
          "not json",
          "[]",
          "{\"issuedAt\":" + now + "}",
          "{\"data\":{}}",
          "{\"issuedAt\":\"x\",\"data\":{}}",
          "{\"issuedAt\":1.5,\"data\":{\"tokens\":" + good + "}}",
          "{\"issuedAt\":" + now + ",\"data\":[]}",
          "{\"issuedAt\":" + now + ",\"data\":{\"tokens\":[]}}",
        }) {
      assertNull(store.read(sealRaw(body)), body);
    }
    assertNull(store.read("garbage"));
    assertNull(store.read(""));
  }

  private static Map<String, Object> tokens() {
    Map<String, Object> tokens = new LinkedHashMap<>();
    tokens.put("accessToken", "a");
    tokens.put("tokenType", "Bearer");
    return tokens;
  }

  private static Map<String, Object> sessionJson(Map<String, Object> tokens) {
    Map<String, Object> session = new HashMap<>();
    session.put("tokens", tokens);
    session.put("createdAt", 1L);
    session.put("updatedAt", 2L);
    return session;
  }

  @Test
  void refusesMalformedSessionJson() {
    assertNotNull(SessionJson.read(sessionJson(tokens())));
    assertNull(SessionJson.read("x"));
    assertNull(SessionJson.read(Map.of("tokens", "x")));
    List<Map.Entry<String, Object>> badTokens =
        List.of(
            Map.entry("accessToken", 1L),
            Map.entry("tokenType", 1L),
            Map.entry("accessTokenExpiresAt", "soon"),
            Map.entry("accessTokenExpiresAt", new BigDecimal("1.5")),
            Map.entry("accessTokenExpiresAt", 9_007_199_254_740_992L),
            Map.entry("accessTokenExpiresAt", -9_007_199_254_740_992L),
            Map.entry("scope", 1L),
            Map.entry("scope", "bad\"scope"),
            Map.entry("idToken", 1L));
    for (Map.Entry<String, Object> bad : badTokens) {
      Map<String, Object> t = tokens();
      t.put(bad.getKey(), bad.getValue());
      assertNull(SessionJson.read(sessionJson(t)), bad.toString());
    }
    Map<String, Object> t = tokens();
    t.put("accessTokenExpiresAt", new BigDecimal("1800000000000.0"));
    SessionData whole = SessionJson.read(sessionJson(t));
    assertNotNull(whole);
    assertEquals(Instant.ofEpochMilli(1_800_000_000_000L), whole.tokens().expiresAt());
    for (Map.Entry<String, Object> bad :
        List.<Map.Entry<String, Object>>of(
            Map.entry("refreshToken", 1L),
            Map.entry("sid", 1L),
            Map.entry("user", "u1"),
            Map.entry("createdAt", "x"))) {
      Map<String, Object> s = sessionJson(tokens());
      s.put(bad.getKey(), bad.getValue());
      assertNull(SessionJson.read(s), bad.toString());
    }
    Map<String, Object> noUpdated = sessionJson(tokens());
    noUpdated.remove("updatedAt");
    assertNull(SessionJson.read(noUpdated));
    Map<String, Object> noCreated = sessionJson(tokens());
    noCreated.remove("createdAt");
    assertNull(SessionJson.read(noCreated));
    assertEquals(Long.MAX_VALUE, SessionJson.millis(Instant.MAX));
    assertEquals(Long.MIN_VALUE, SessionJson.millis(Instant.MIN));
  }

  @Test
  void sessionDataCopiesAndChanges() {
    Map<String, Object> claims = new HashMap<>();
    claims.put("sub", "u1");
    SessionData data = session("r-1").withUser(claims);
    claims.put("sub", "u2");
    assertEquals("u1", data.user().get("sub"));
    assertThrows(UnsupportedOperationException.class, () -> data.user().put("x", "y"));
    assertNull(data.withUser(null).user());
    assertNull(data.withSid(null).sid());
    assertEquals("https://op.example", data.withIss("https://op.example").iss());
    assertEquals(NOW.plusSeconds(1), data.withUpdatedAt(NOW.plusSeconds(1)).updatedAt());
    assertEquals(NOW.minusSeconds(1), data.withCreatedAt(NOW.minusSeconds(1)).createdAt());
    ClientToken other = new ClientToken(Secret.of("b"), "DPoP", null, null, null, null);
    assertNull(data.withTokens(other).refreshToken());
    assertThrows(NullPointerException.class, () -> SessionData.of(other, null));
    assertFalse(data.toString().contains("access-1"));
  }

  @Test
  void capabilitiesAreSubinterfaces() {
    MemorySessionStore memory = MemorySessionStore.create();
    EncryptedCookieSessionStore cookie = EncryptedCookieSessionStore.builder(SECRET).build();
    assertTrue(SessionStore.supportsRefreshLock(memory));
    assertTrue(SessionStore.supportsBackchannelLogout(memory));
    assertEquals(Optional.empty(), SessionStore.maxAgeOf(memory));
    assertFalse(SessionStore.supportsRefreshLock(cookie));
    assertFalse(SessionStore.supportsBackchannelLogout(cookie));
  }

  @Test
  void memoryStoreUpdatesOnlyLiveSessions() {
    MemorySessionStore store = MemorySessionStore.create();
    OAuth2Exception e =
        assertThrows(OAuth2Exception.class, () -> store.update("nope", session("r")));
    assertEquals(ErrorCode.Standard.INVALID_GRANT.value(), e.code().value());
    String id = store.create(session("r-1"));
    assertEquals(id, store.update(id, session("r-2")));
    store.destroy(id);
    assertNull(store.read(id));
    assertTrue(store.toString().contains("leases=none"));
    assertThrows(
        IllegalArgumentException.class,
        () -> MemorySessionStore.builder().refreshLease(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> MemorySessionStore.builder().refreshLockWait(Duration.ofSeconds(-1)));
  }

  @Test
  void emptySessionIdNeverMatchesOrFallsBackToSubject() {
    LogoutCriteria criteria = new LogoutCriteria("op-1", Secret.of(""));
    SessionData data = session("r").withSub("op-1");
    assertFalse(criteria.matches(data.withSid(null)));
    assertFalse(criteria.matches(data.withSid(Secret.of(""))));
    assertThrows(
        IllegalArgumentException.class,
        () -> new LogoutCriteria("op-1", Secret.of(Secret.PLACEHOLDER)));
  }

  @Test
  void memoryStoreDestroysByTheOpSubjectNotTheResolvedUser() {
    MemorySessionStore store = MemorySessionStore.create();
    String resolved =
        store.create(session("r").withSid(null).withSub("op-1").withUser(Map.of("sub", "app-7")));
    String other =
        store.create(session("r").withSid(null).withSub("op-2").withUser(Map.of("sub", "op-1")));
    String noSid = store.create(session("r").withSid(null).withSub("op-3").withUser(null));
    String otherSid =
        store.create(session("r").withSid(Secret.of("S2")).withSub("op-3").withUser(null));
    String legacy = store.create(session("r").withSid(null).withUser(Map.of("sub", "op-4")));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("op-1", null)));
    assertNull(store.read(resolved));
    assertNotNull(store.read(other));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("op-3", Secret.of("S1"))));
    assertNull(store.read(noSid));
    assertNotNull(store.read(otherSid));
    assertEquals(0, store.destroyByLogout(new LogoutCriteria(null, Secret.of("S1"))));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("op-4", null)));
    assertNull(store.read(legacy));
  }

  @Test
  void memoryStoreDestroysByLogout() {
    MemorySessionStore store = MemorySessionStore.create();
    String a = store.create(session("r").withSid(Secret.of("sid-a")));
    String b = store.create(session("r").withSid(Secret.of("sid-b")));
    String c = store.create(session("r").withSid(null).withUser(Map.of("sub", "u2")));
    String d = store.create(session("r").withSid(null).withUser(null));
    assertEquals(0, store.destroyByLogout(new LogoutCriteria(null, null)));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("u1", Secret.of("sid-a"))));
    assertNull(store.read(a));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("u1", null)));
    assertNull(store.read(b));
    assertNotNull(store.read(c));
    assertNotNull(store.read(d));
    assertEquals(1, store.destroyByLogout(new LogoutCriteria("u2", null)));
  }

  @Test
  void anExpiredLeaseLosesTheLock() throws Exception {
    MovingClock clock = new MovingClock(NOW);
    MemorySessionStore store =
        MemorySessionStore.builder().refreshLease(Duration.ofSeconds(10)).clock(clock).build();
    String id = store.create(session("r-1"));
    String outcome =
        store.withRefreshLock(
            id,
            outer -> {
              clock.advance(Duration.ofSeconds(10));
              String inner =
                  store.withRefreshLock(
                      id,
                      lease -> {
                        assertThrows(OAuth2Exception.class, () -> outer.update(session("r-x")));
                        assertFalse(outer.destroy(Secret.of("r-1")));
                        return lease.update(session("r-2"));
                      });
              assertEquals(id, inner);
              assertThrows(OAuth2Exception.class, () -> outer.update(session("r-y")));
              return "outer";
            });
    assertEquals("outer", outcome);
    assertTrue(Secret.same(Secret.of("r-2"), store.read(id).refreshToken()));
    assertEquals("next", store.withRefreshLock(id, lease -> "next"));
    assertTrue(store.toString().contains("PT10S"));
  }

  @Test
  void aWaiterGivesUpAfterTheLockWait() throws Exception {
    MemorySessionStore store =
        MemorySessionStore.builder().refreshLockWait(Duration.ofMillis(50)).build();
    String id = store.create(session("r-1"));
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    CompletableFuture<String> holder =
        CompletableFuture.supplyAsync(() -> {
          try {
            return store.withRefreshLock(
                id,
                lease -> {
                  held.countDown();
                  release.await();
                  return "held";
                });
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        });
    held.await();
    TimeoutException timeout =
        assertThrows(TimeoutException.class, () -> store.withRefreshLock(id, lease -> "late"));
    assertTrue(timeout.getMessage().contains("refresh lock"));
    release.countDown();
    assertEquals("held", holder.get());
  }

  @Test
  void anInterruptedWaiterStopsWaiting() throws Exception {
    MemorySessionStore store = MemorySessionStore.create();
    String id = store.create(session("r-1"));
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    Thread holder =
        Thread.ofPlatform()
            .start(() -> {
              try {
                store.withRefreshLock(
                    id,
                    lease -> {
                      held.countDown();
                      release.await();
                      return "held";
                    });
              } catch (Exception e) {
                throw new IllegalStateException(e);
              }
            });
    held.await();
    AtomicReference<Throwable> thrown = new AtomicReference<>();
    Thread waiter =
        Thread.ofPlatform()
            .start(() -> {
              try {
                store.withRefreshLock(id, lease -> "late");
              } catch (Exception e) {
                thrown.set(e);
              }
            });
    while (waiter.getState() != Thread.State.WAITING) {
      Thread.sleep(5);
    }
    waiter.interrupt();
    waiter.join();
    assertSame(InterruptedException.class, thrown.get().getClass());
    release.countDown();
    holder.join();
  }
}
