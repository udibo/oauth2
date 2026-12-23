package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.AuthRequestStorageFactory;
import com.udibo.oauth2.bff.BackchannelLogout;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.ProxyOptions;
import com.udibo.oauth2.bff.SessionData;
import com.udibo.oauth2.bff.SessionStore;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.testing.BffTesting;
import com.udibo.oauth2.testing.ManualClock;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class BffServletTest {
  private static final String ISSUER = "https://op.example";
  private static final String APP = "https://app.example";

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final List<HttpRequest> upstream = new ArrayList<>();

  private final HttpTransport transport =
      (request, limits) -> {
        String url = request.uri().toString();
        if (url.equals(ISSUER + "/.well-known/oauth-authorization-server")
            || url.equals(ISSUER + "/.well-known/openid-configuration")) {
          return json(
              200,
              "{\"issuer\":\""
                  + ISSUER
                  + "\",\"authorization_endpoint\":\""
                  + ISSUER
                  + "/authorize\",\"token_endpoint\":\""
                  + ISSUER
                  + "/token\",\"jwks_uri\":\""
                  + ISSUER
                  + "/jwks\"}");
        }
        upstream.add(request);
        return json(200, "{\"ok\":true}");
      };

  private static HttpResponse json(int status, String body) {
    return HttpResponse.of(
        status,
        HttpHeaders.of("content-type", "application/json"),
        body.getBytes(StandardCharsets.UTF_8));
  }

  private Bff.Builder builder(SessionStore store) {
    DirectClient client =
        DirectClient.builder("bff")
            .issuer(ISSUER)
            .clientSecret(Secret.of("bff-secret"))
            .clock(clock)
            .transport(transport)
            .build();
    return Bff.builder(client, APP + "/auth/callback", store, AuthRequestStorageFactory.memory())
        .clock(clock);
  }

  private Bff bff() {
    return builder(MemorySessionStore.builder().clock(clock).build()).build();
  }

  private static OAuth2FilterTest.FakeRequest at(String method, String path) {
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.method = method;
    int query = path.indexOf('?');
    request.url = APP + (query < 0 ? path : path.substring(0, query));
    request.query = query < 0 ? null : path.substring(query + 1);
    request.servletPath = "";
    request.pathInfo = query < 0 ? path : path.substring(0, query);
    return request;
  }

  private static OAuth2FilterTest.FakeResponse run(
      jakarta.servlet.http.HttpServlet servlet, OAuth2FilterTest.FakeRequest request)
      throws Exception {
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    servlet.service(request.proxy(), response.proxy());
    return response;
  }

  @Test
  void servesTheRoutes() throws Exception {
    Bff bff = bff();
    BffServlet servlet = new BffServlet(bff);

    OAuth2FilterTest.FakeResponse login = run(servlet, at("GET", "/auth/login?return_to=%2Fx"));
    assertEquals(302, login.status);
    String location = login.header("Location");
    assertNotNull(location);
    assertTrue(location.startsWith(ISSUER + "/authorize?"), location);
    assertEquals(302, run(servlet, at("POST", "/auth/login")).status);

    OAuth2FilterTest.FakeResponse session =
        run(servlet, at("GET", "/auth/session").header("x-csrf", "1"));
    assertEquals(200, session.status);
    assertTrue(session.body().contains("\"isAuthenticated\":false"), session.body());

    OAuth2FilterTest.FakeResponse head =
        run(servlet, at("HEAD", "/auth/session").header("x-csrf", "1"));
    assertEquals(200, head.status);
    assertEquals("", head.body());

    OAuth2FilterTest.FakeResponse callback = run(servlet, at("GET", "/auth/callback?state=x"));
    assertEquals(400, callback.status);

    String cookie = BffTesting.createTestSession(bff);
    OAuth2FilterTest.FakeResponse logout =
        run(servlet, at("POST", "/auth/logout").header("cookie", cookie).header("x-csrf", "1"));
    assertTrue(logout.status < 500, "logout answered " + logout.status);
    assertEquals(null, BffTesting.readTestSession(bff, cookie));
  }

  @Test
  void matchesTheServletPathAndPathInfoTogether() throws Exception {
    BffServlet servlet = new BffServlet(bff());
    OAuth2FilterTest.FakeRequest request = at("GET", "/auth/session").header("x-csrf", "1");
    request.servletPath = "/auth";
    request.pathInfo = "/session";
    assertEquals(200, run(servlet, request).status);
    request.servletPath = "/auth/session";
    request.pathInfo = null;
    assertEquals(200, run(servlet, request).status);
  }

  @Test
  void refusesOtherMethodsAndPaths() throws Exception {
    BffServlet servlet = new BffServlet(bff());
    OAuth2FilterTest.FakeResponse put = run(servlet, at("PUT", "/auth/login"));
    assertEquals(405, put.status);
    assertEquals("GET, POST, HEAD", put.header("Allow"));
    OAuth2FilterTest.FakeResponse post = run(servlet, at("POST", "/auth/session"));
    assertEquals(405, post.status);
    assertEquals("GET, HEAD", post.header("Allow"));
    assertEquals(404, run(servlet, at("GET", "/auth/other")).status);
    assertEquals(404, run(servlet, at("POST", "/auth/backchannel")).status);
  }

  @Test
  void servesTheBackchannelReceiverWhenConfigured() throws Exception {
    Bff bff =
        builder(MemorySessionStore.builder().clock(clock).build())
            .backchannelLogout(BackchannelLogout.of(token -> null))
            .build();
    BffServlet servlet = new BffServlet(bff);
    assertEquals(
        List.of(
            "/auth/login", "/auth/callback", "/auth/logout", "/auth/session", "/auth/backchannel"),
        BffServlet.urlPatterns(bff));
    assertEquals(4, BffServlet.urlPatterns(bff()).size());

    OAuth2FilterTest.FakeRequest request =
        at("POST", "/auth/backchannel").type("application/x-www-form-urlencoded");
    request.body = "logout_token=a.b.c".getBytes(StandardCharsets.UTF_8);
    OAuth2FilterTest.FakeResponse refused = run(servlet, request);
    assertEquals(400, refused.status);
    assertTrue(refused.body().contains("invalid_request"), refused.body());

    OAuth2FilterTest.FakeResponse get = run(servlet, at("GET", "/auth/backchannel"));
    assertEquals(405, get.status);
    assertEquals("POST", get.header("Allow"));
  }

  /** A store whose reads fail as {@link #failure} says. */
  private static final class FailingStore implements SessionStore {
    private final Exception failure;

    FailingStore(Exception failure) {
      this.failure = failure;
    }

    @Override
    public String create(SessionData data) throws Exception {
      throw failure;
    }

    @Override
    public @Nullable SessionData read(String cookieValue) throws Exception {
      throw failure;
    }

    @Override
    public String update(String cookieValue, SessionData data) throws Exception {
      throw failure;
    }

    @Override
    public void destroy(String cookieValue) throws Exception {
      throw failure;
    }
  }

  @Test
  void writesStoreFailuresAndInterrupts() throws Exception {
    Bff failing = builder(new FailingStore(new IllegalStateException("down"))).build();
    OAuth2FilterTest.FakeRequest request =
        at("GET", "/auth/session")
            .header("x-csrf", "1")
            .header("cookie", failing.cookieName() + "=abc");
    OAuth2FilterTest.FakeResponse response = run(new BffServlet(failing), request);
    assertTrue(response.status >= 500, "answered " + response.status);

    Bff interrupted = builder(new FailingStore(new InterruptedException())).build();
    OAuth2FilterTest.FakeRequest again =
        at("GET", "/auth/session")
            .header("x-csrf", "1")
            .header("cookie", interrupted.cookieName() + "=abc");
    assertThrows(InterruptedIOException.class, () -> run(new BffServlet(interrupted), again));
    assertTrue(Thread.interrupted());
  }

  @Test
  void proxiesApiCalls() throws Exception {
    Bff bff = bff();
    BffProxyServlet servlet =
        new BffProxyServlet(
            bff.proxy(
                "https://api.example/v1",
                ProxyOptions.DEFAULTS.withStripPrefix("/api").withTransport(transport)));
    String cookie = BffTesting.createTestSession(bff);

    OAuth2FilterTest.FakeRequest get =
        at("GET", "/api/items?x=1").header("cookie", cookie).header("x-csrf", "1");
    OAuth2FilterTest.FakeResponse answer = run(servlet, get);
    assertEquals(200, answer.status);
    assertEquals("{\"ok\":true}", answer.body());
    assertEquals("https://api.example/v1/items?x=1", upstream.get(0).uri().toString());

    OAuth2FilterTest.FakeRequest post =
        at("POST", "/api/items")
            .header("cookie", cookie)
            .header("x-csrf", "1")
            .type("application/json");
    post.body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    assertEquals(200, run(servlet, post).status);
    assertEquals("{\"a\":1}", new String(upstream.get(1).body(), StandardCharsets.UTF_8));

    OAuth2FilterTest.FakeRequest head =
        at("HEAD", "/api/items").header("cookie", cookie).header("x-csrf", "1");
    OAuth2FilterTest.FakeResponse headAnswer = run(servlet, head);
    assertEquals(200, headAnswer.status);
    assertEquals("", headAnswer.body());

    assertEquals(401, run(servlet, at("GET", "/api/items").header("x-csrf", "1")).status);
  }

  @Test
  void refusesALargeBodyBeforeTheUpstream() throws Exception {
    Bff bff = bff();
    BffProxyServlet servlet =
        new BffProxyServlet(
            bff.proxy(
                "https://api.example",
                ProxyOptions.DEFAULTS.withStripPrefix("/api").withTransport(transport)),
            4);
    OAuth2FilterTest.FakeRequest post =
        at("POST", "/api/items")
            .header("cookie", BffTesting.createTestSession(bff))
            .header("x-csrf", "1");
    post.body = "12345".getBytes(StandardCharsets.UTF_8);
    OAuth2FilterTest.FakeResponse answer = run(servlet, post);
    assertEquals(413, answer.status);
    assertEquals("no-store", answer.header("cache-control"));
    assertTrue(upstream.isEmpty());
    assertThrows(
        IllegalArgumentException.class,
        () -> new BffProxyServlet(bff.proxy("https://api.example", ProxyOptions.DEFAULTS), -1));
  }

  @Test
  void writesProxyStoreFailuresAndInterrupts() throws Exception {
    Bff failing = builder(new FailingStore(new IllegalStateException("down"))).build();
    BffProxyServlet servlet =
        new BffProxyServlet(failing.proxy("https://api.example", ProxyOptions.DEFAULTS));
    OAuth2FilterTest.FakeRequest request =
        at("GET", "/x").header("x-csrf", "1").header("cookie", failing.cookieName() + "=abc");
    assertTrue(run(servlet, request).status >= 500);

    Bff interrupted = builder(new FailingStore(new InterruptedException())).build();
    BffProxyServlet stopped =
        new BffProxyServlet(interrupted.proxy("https://api.example", ProxyOptions.DEFAULTS));
    OAuth2FilterTest.FakeRequest again =
        at("GET", "/x").header("x-csrf", "1").header("cookie", interrupted.cookieName() + "=abc");
    assertThrows(InterruptedIOException.class, () -> run(stopped, again));
    assertTrue(Thread.interrupted());
  }
}
