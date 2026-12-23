package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.SessionData;
import com.udibo.oauth2.bff.SessionStore;
import com.udibo.oauth2.testing.AuthenticatedTestSession;
import com.udibo.oauth2.testing.BffTesting;
import com.udibo.oauth2.testing.ManualClock;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import java.io.IOException;
import java.time.Instant;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** The servlet filter over {@link Bff#protect}. */
class BffProtectFilterTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final String APP = "https://app.example";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryTokenStore<App, Member> tokens =
      MemoryTokenStore.create(MemoryAuthorizationCodeService.<App, Member>create(), clock);
  private final ResourceServer<App, Member> resource =
      ResourceServer.builder(tokens).clock(clock).build();

  private Bff bff(SessionStore store) {
    DirectClient client =
        DirectClient.builder("bff")
            .issuer("https://op.example")
            .clientSecret(Secret.of("bff-secret"))
            .clock(clock)
            .transport((request, limits) -> {
              throw new IOException("no upstream calls expected");
            })
            .build();
    return Bff.builder(client, APP + "/auth/callback", store, AuthRequestStorageFactory.memory())
        .clock(clock)
        .build();
  }

  private Bff bff() {
    return bff(MemorySessionStore.builder().clock(clock).build());
  }

  private String session(Bff bff, Scope scope) throws Exception {
    return BffTesting.createAuthenticatedTestSession(
        bff,
        tokens,
        AuthenticatedTestSession.<App, Member>of(new App("bff"))
            .withUser(new Member("u1"))
            .withScope(scope));
  }

  private static OAuth2FilterTest.FakeRequest get(String path) {
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.url = APP + path;
    return request;
  }

  private static final class Chain implements FilterChain {
    @Nullable ServletRequest request;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response) {
      this.request = request;
    }
  }

  @Test
  void admitsASessionAndExposesItsToken() throws Exception {
    Bff bff = bff();
    BffProtectFilter<App, Member> filter =
        BffProtectFilter.builder(bff, resource).scope(Scope.of("read")).build();
    OAuth2FilterTest.FakeRequest request =
        get("/api/me")
            .header("cookie", session(bff, Scope.of("read", "write")))
            .header("x-csrf", "1");
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(request.proxy(), response.proxy(), chain);

    ServletRequest passed = chain.request;
    assertNotNull(passed);
    Token<App, Member> token = BffProtectFilter.token(passed);
    Member user = token.user();
    assertNotNull(user);
    assertEquals("u1", user.id());
    assertEquals(200, response.status);
  }

  @Test
  void admitsABearerTokenWithoutASession() throws Exception {
    Bff bff = bff();
    tokens.save(
        Token.<App, Member>builder(Secret.of("t1"), new App("bff"))
            .accessTokenExpiresAt(clock.instant().plusSeconds(60))
            .build());
    BffProtectFilter<App, Member> filter = BffProtectFilter.builder(bff, resource).build();
    Chain chain = new Chain();
    filter.doFilter(
        get("/api/me").header("Authorization", "Bearer t1").proxy(),
        new OAuth2FilterTest.FakeResponse().proxy(),
        chain);
    assertNotNull(chain.request);
  }

  @Test
  void refusesASessionWithoutTheCsrfHeader() throws Exception {
    Bff bff = bff();
    BffProtectFilter<App, Member> filter = BffProtectFilter.builder(bff, resource).build();
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(
        get("/api/me").header("cookie", session(bff, Scope.of("read"))).proxy(),
        response.proxy(),
        chain);
    assertNull(chain.request);
    assertEquals(403, response.status);
  }

  @Test
  void answersTheResourceServersRefusals() throws Exception {
    Bff bff = bff();
    BffProtectFilter<App, Member> filter =
        BffProtectFilter.builder(bff, resource).scope(Scope.of("admin")).build();

    OAuth2FilterTest.FakeResponse anonymous = new OAuth2FilterTest.FakeResponse();
    Chain none = new Chain();
    filter.doFilter(get("/api/admin").proxy(), anonymous.proxy(), none);
    assertNull(none.request);
    assertEquals(401, anonymous.status);
    assertNotNull(anonymous.header("WWW-Authenticate"));

    OAuth2FilterTest.FakeResponse narrow = new OAuth2FilterTest.FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(
        get("/api/admin")
            .header("cookie", session(bff, Scope.of("read")))
            .header("x-csrf", "1")
            .proxy(),
        narrow.proxy(),
        chain);
    assertNull(chain.request);
    assertEquals(403, narrow.status);
    String challenge = narrow.header("WWW-Authenticate");
    assertNotNull(challenge);
    assertTrue(challenge.contains("insufficient_scope"), challenge);
  }

  @Test
  void writesNoBodyForAHeadRefusal() throws Exception {
    BffProtectFilter<App, Member> filter = BffProtectFilter.builder(bff(), resource).build();
    OAuth2FilterTest.FakeRequest request = get("/api/me");
    request.method = "HEAD";
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    filter.doFilter(request.proxy(), response.proxy(), new Chain());
    assertEquals(401, response.status);
    assertEquals("", response.body());
  }

  @Test
  void writesASessionStoreFailure() throws Exception {
    SessionStore failing =
        new SessionStore() {
          @Override
          public String create(SessionData data) throws Exception {
            throw new IOException("down");
          }

          @Override
          public @Nullable SessionData read(String cookieValue) throws Exception {
            throw new IOException("down");
          }

          @Override
          public String update(String cookieValue, SessionData data) throws Exception {
            throw new IOException("down");
          }

          @Override
          public void destroy(String cookieValue) throws Exception {
            throw new IOException("down");
          }
        };
    Bff bff = bff(failing);
    BffProtectFilter<App, Member> filter = BffProtectFilter.builder(bff, resource).build();
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    Chain chain = new Chain();
    filter.doFilter(
        get("/api/me").header("cookie", bff.cookieName() + "=abc").header("x-csrf", "1").proxy(),
        response.proxy(),
        chain);
    assertNull(chain.request);
    assertTrue(response.status >= 500, "answered " + response.status);
  }

  @Test
  void refusesNonHttpExchangesAndUnfilteredReads() {
    BffProtectFilter<App, Member> filter = BffProtectFilter.builder(bff(), resource).build();
    ServletRequest plain =
        (ServletRequest)
            java.lang.reflect.Proxy.newProxyInstance(
                ServletRequest.class.getClassLoader(),
                new Class<?>[] {ServletRequest.class},
                (self, m, args) -> null);
    assertThrows(
        ServletException.class,
        () -> filter.doFilter(plain, new OAuth2FilterTest.FakeResponse().proxy(), new Chain()));
    assertThrows(IllegalStateException.class, () -> BffProtectFilter.token(get("/api/me").proxy()));
    assertTrue(filter.toString().startsWith("BffProtectFilter["), filter.toString());
    assertTrue(
        BffProtectFilter.builder(bff(), resource)
            .scope(Scope.of("read"))
            .build()
            .toString()
            .contains("scope=read"));
  }
}
