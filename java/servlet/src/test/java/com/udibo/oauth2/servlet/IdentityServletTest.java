package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.identity.IdentityPaths;
import com.udibo.oauth2.identity.IdentityRoutes;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.testing.MemoryTokenFlowStore;
import jakarta.servlet.ServletException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class IdentityServletTest {
  private static final String APP = "https://app.example";

  record Person(String id) implements IdentityUser {}

  /** A store with nobody in it, which refuses to create anyone. */
  static final class Empty implements IdentityUserStore<Person> {
    @Override
    public Person create(Map<String, Object> profile, PasswordCredential credential) {
      throw new IllegalStateException("store offline");
    }

    @Override
    public Optional<Person> findByIdentifier(String identifier) {
      return Optional.empty();
    }

    @Override
    public Optional<Person> findByEmail(String email) {
      return Optional.empty();
    }

    @Override
    public Optional<String> emailOf(Person user) {
      return Optional.empty();
    }

    @Override
    public Optional<PasswordCredential> getCredential(String userId) {
      return Optional.empty();
    }

    @Override
    public void setCredential(String userId, PasswordCredential credential) {}

    @Override
    public int resetCredential(String userId, PasswordCredential credential) {
      return 0;
    }

    @Override
    public boolean replaceCredential(
        String userId,
        @Nullable PasswordCredential expected,
        PasswordCredential credential,
        @Nullable ReplaceCredentialBinding binding) {
      return false;
    }

    @Override
    public void markEmailVerified(String userId, @Nullable String email) {}

    @Override
    public Optional<Secret> getLegacyCredential(String userId) {
      return Optional.empty();
    }

    @Override
    public void clearLegacyCredential(String userId) {}
  }

  private static IdentityService<Person> service() {
    return IdentityService.builder(new Empty())
        .tokens(new TokenFlowService(new MemoryTokenFlowStore()))
        .sleeper(duration -> {})
        .build();
  }

  private static OAuth2FilterTest.FakeRequest post(String path, String json) {
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.method = "POST";
    request.url = APP + path;
    request.servletPath = "";
    request.pathInfo = path;
    request.type("application/json");
    request.body = json.getBytes(StandardCharsets.UTF_8);
    return request;
  }

  private static OAuth2FilterTest.FakeResponse run(
      IdentityServlet servlet, OAuth2FilterTest.FakeRequest request) throws Exception {
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    servlet.service(request.proxy(), response.proxy());
    return response;
  }

  @Test
  void servesTheRoutesAtTheServletPathPlusPathInfo() throws Exception {
    IdentityRoutes<Person> routes =
        IdentityRoutes.builder(service())
            .paths(IdentityPaths.DEFAULTS.under("/auth"))
            .onAuthenticated(
                (request, user, action) -> HttpResponse.of(204, HttpHeaders.EMPTY, new byte[0]))
            .build();
    IdentityServlet servlet = new IdentityServlet(routes);
    assertEquals(
        List.of(
            "/auth/signup", "/auth/signin", "/auth/password/reset-request", "/auth/password/reset"),
        IdentityServlet.urlPatterns(routes));

    OAuth2FilterTest.FakeResponse ok =
        run(servlet, post("/auth/password/reset-request", "{\"email\":\"a@b.co\"}"));
    assertEquals(200, ok.status);
    assertEquals("{\"ok\":true}", ok.body());

    OAuth2FilterTest.FakeRequest split = post("/auth/signin", "{\"identifier\":\"a\"}");
    split.servletPath = "/auth";
    split.pathInfo = "/signin";
    OAuth2FilterTest.FakeResponse refused = run(servlet, split);
    assertEquals(401, refused.status);
    assertTrue(refused.body().contains("invalid_credentials"), refused.body());

    assertEquals(404, run(servlet, post("/auth/email/verify", "{}")).status);
    OAuth2FilterTest.FakeRequest get = post("/auth/signin", "");
    get.method = "GET";
    OAuth2FilterTest.FakeResponse notAllowed = run(servlet, get);
    assertEquals(405, notAllowed.status);
    assertEquals("POST", notAllowed.header("Allow"));
  }

  @Test
  void refusesABodyOverTheLimitWithoutBufferingIt() throws Exception {
    IdentityRoutes<Person> routes = IdentityRoutes.builder(service()).maxBodyBytes(16).build();
    IdentityServlet servlet = new IdentityServlet(routes, 16);
    OAuth2FilterTest.FakeResponse refused =
        run(servlet, post("/password/reset-request", "{\"email\":\"" + "a".repeat(64) + "\"}"));
    assertEquals(413, refused.status);
    assertThrows(IllegalArgumentException.class, () -> new IdentityServlet(routes, 0));
  }

  @Test
  void reportsAFailureThatIsNotAnIdentityExceptionToTheContainer() throws Exception {
    IdentityRoutes<Person> routes =
        IdentityRoutes.builder(service())
            .onAuthenticated(
                (request, user, action) -> HttpResponse.of(204, HttpHeaders.EMPTY, new byte[0]))
            .sessionUserId(request -> {
              throw new Exception("session store offline");
            })
            .build();
    IdentityServlet servlet = new IdentityServlet(routes);
    assertThrows(
        IllegalStateException.class,
        () -> run(servlet, post("/signup", "{\"password\":\"hunter2hunter2\",\"email\":\"x\"}")));
    assertThrows(
        ServletException.class, () -> run(servlet, post("/email/verify", "{\"token\":\"t\"}")));
  }

  @Test
  void anInterruptIsNeverAnErrorResponse() {
    IdentityRoutes<Person> routes =
        IdentityRoutes.builder(service())
            .sessionUserId(request -> {
              throw new InterruptedException();
            })
            .build();
    IdentityServlet servlet = new IdentityServlet(routes);
    assertThrows(
        InterruptedIOException.class,
        () -> run(servlet, post("/email/verify", "{\"token\":\"t\"}")));
    assertTrue(Thread.interrupted(), "the interrupt flag is restored");
  }
}
