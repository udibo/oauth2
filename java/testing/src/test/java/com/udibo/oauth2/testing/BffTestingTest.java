package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.Protected;
import com.udibo.oauth2.bff.SessionData;
import com.udibo.oauth2.bff.SessionStore;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class BffTestingTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  private Bff bff(SessionStore store) {
    DirectClient client =
        DirectClient.builder("bff")
            .issuer("https://op.example")
            .clientSecret(Secret.of("bff-secret"))
            .clock(clock)
            .build();
    return Bff.builder(
            client, "https://app.example/auth/callback", store, AuthRequestStorageFactory.memory())
        .clock(clock)
        .build();
  }

  private Bff memoryBff() {
    return bff(MemorySessionStore.builder().clock(clock).build());
  }

  private static SessionData held(Bff bff, String cookie) throws Exception {
    SessionData data = BffTesting.readTestSession(bff, cookie);
    assertNotNull(data);
    return data;
  }

  @Test
  void seedsADefaultSession() throws Exception {
    Bff bff = memoryBff();
    String cookie = BffTesting.createTestSession(bff);
    assertTrue(cookie.startsWith(bff.cookieName() + "="));
    SessionData data = held(bff, cookie);
    assertEquals("Bearer", data.tokens().tokenType());
    assertEquals(32, data.tokens().accessToken().expose().length());
    assertEquals(clock.instant().plus(Duration.ofHours(1)), data.tokens().expiresAt());
    assertNull(data.refreshToken());
    assertNull(data.user());
    assertEquals(clock.instant(), data.createdAt());
    assertEquals(clock.instant(), data.updatedAt());
    assertNotEquals(
        data.tokens().accessToken().expose(),
        held(bff, BffTesting.createTestSession(bff)).tokens().accessToken().expose());
  }

  @Test
  void seedsWhatItIsGiven() throws Exception {
    Bff bff = memoryBff();
    Instant created = clock.instant().minus(Duration.ofHours(2));
    ClientToken tokens =
        new ClientToken(
            Secret.of("at"), "DPoP", Secret.of("old"), null, Scope.parse("read"), created);
    String cookie =
        BffTesting.createTestSession(
            bff,
            TestSession.DEFAULTS
                .withTokens(tokens)
                .withRefreshToken(Secret.of("rt"))
                .withUser(Map.of("sub", "u1"))
                .withCreatedAt(created)
                .withUpdatedAt(created.plusSeconds(5)));
    SessionData data = held(bff, cookie);
    assertEquals("at", data.tokens().accessToken().expose());
    assertEquals("DPoP", data.tokens().tokenType());
    Secret refresh = data.refreshToken();
    assertNotNull(refresh);
    assertEquals("rt", refresh.expose());
    assertEquals(Scope.parse("read"), data.tokens().scope());
    assertEquals(Map.of("sub", "u1"), data.user());
    assertEquals(created, data.createdAt());
    assertEquals(created.plusSeconds(5), data.updatedAt());
  }

  @Test
  void agesTheAccessTokenInAStatefulStore() throws Exception {
    Bff bff = memoryBff();
    String cookie = BffTesting.createTestSession(bff);
    clock.advance(Duration.ofMinutes(1));
    String next = BffTesting.forceTokenExpiry(bff, cookie);
    assertEquals(cookie, next);
    SessionData data = held(bff, next);
    assertEquals(clock.instant().minusSeconds(1), data.tokens().expiresAt());
    assertEquals(clock.instant(), data.updatedAt());

    Instant at = clock.instant().minus(Duration.ofDays(1));
    BffTesting.forceTokenExpiry(bff, next, at);
    assertEquals(at, held(bff, next).tokens().expiresAt());
  }

  @Test
  void resealsStatelessSessions() throws Exception {
    Bff bff =
        bff(
            EncryptedCookieSessionStore.builder(Secret.of("0123456789abcdef0123456789abcdef"))
                .clock(clock)
                .build());
    String cookie =
        BffTesting.createTestSession(bff, TestSession.DEFAULTS.withRefreshToken(Secret.of("rt")));
    String next = BffTesting.forceTokenExpiry(bff, cookie);
    assertNotEquals(cookie, next);
    SessionData data = held(bff, next);
    assertEquals(clock.instant().minusSeconds(1), data.tokens().expiresAt());
    Secret refresh = data.refreshToken();
    assertNotNull(refresh);
    assertEquals("rt", refresh.expose());
  }

  @Test
  void refusesAMissingSession() throws Exception {
    Bff bff = memoryBff();
    IllegalArgumentException error =
        assertThrows(
            IllegalArgumentException.class,
            () -> BffTesting.forceTokenExpiry(bff, bff.cookieName() + "=nope"));
    assertTrue(error.getMessage().contains("no session found"));
    assertNull(BffTesting.readTestSession(bff, "nope"));
  }

  @Test
  void readsTheNamedCookieFromAHeader() {
    assertEquals("abc", BffTesting.cookieValue("abc", "s"));
    assertEquals("two", BffTesting.cookieValue("a=1; s=two; b=3", "s"));
    assertEquals("x=y", BffTesting.cookieValue("s=x=y", "s"));
    assertThrows(IllegalArgumentException.class, () -> BffTesting.cookieValue("a=1; b=3", "s"));
    assertThrows(IllegalArgumentException.class, () -> BffTesting.cookieValue("a=1; novalue", "s"));
  }

  @Test
  void mintsATokenTheResourceServerAccepts() throws Exception {
    Bff bff = memoryBff();
    MemoryTokenStore<App, Person> tokens =
        MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock);
    ResourceServer<App, Person> resource = ResourceServer.builder(tokens).clock(clock).build();
    String cookie =
        BffTesting.createAuthenticatedTestSession(
            bff,
            tokens,
            AuthenticatedTestSession.<App, Person>of(new App("spa"))
                .withUser(new Person("u1"))
                .withScope(Scope.parse("read write"))
                .withAccessTokenLifetime(Duration.ofMinutes(5))
                .withClaims(Map.of("sub", "u1", "name", "Alice")));
    SessionData data = held(bff, cookie);
    assertEquals(Map.of("sub", "u1", "name", "Alice"), data.user());
    assertEquals(clock.instant().plus(Duration.ofMinutes(5)), data.tokens().expiresAt());

    HttpRequest request =
        HttpRequest.builder("GET", URI.create("https://app.example/api/me"))
            .header("cookie", cookie)
            .header("x-csrf", "1")
            .build();
    Protected<App, Person> answer = bff.protect(resource, request, Scope.parse("read"));
    var authenticated = assertInstanceOf(Protected.Authenticated.class, answer);
    @Nullable Object user = authenticated.token().user();
    assertEquals(new Person("u1"), user);
    assertEquals(new App("spa"), authenticated.token().client());

    String bare = BffTesting.createTestSession(bff);
    HttpRequest unknown =
        HttpRequest.builder("GET", URI.create("https://app.example/api/me"))
            .header("cookie", bare)
            .header("x-csrf", "1")
            .build();
    assertInstanceOf(Protected.Respond.class, bff.protect(resource, unknown, null));
  }

  @Test
  void checksAuthenticatedSessionParts() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            AuthenticatedTestSession.<App, Person>of(new App("spa"))
                .withAccessTokenLifetime(Duration.ZERO));
    assertNull(AuthenticatedTestSession.<App, Person>of(new App("spa")).claims());
  }
}
