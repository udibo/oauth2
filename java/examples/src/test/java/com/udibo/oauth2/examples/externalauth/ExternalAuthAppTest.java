package com.udibo.oauth2.examples.externalauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.testing.BffTesting;
import com.udibo.oauth2.testing.TestSession;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * The example's own wiring over stub parts: a token reader standing in for introspection and a
 * transport standing in for the API service. The introspection wire format is covered by the
 * library's own tests. The cases follow the Rust example's tests.
 */
class ExternalAuthAppTest {
  /** A request the stub API service received. */
  record Forwarded(String method, String uri, @Nullable String authorization) {}

  private static final List<Forwarded> FORWARDED = new CopyOnWriteArrayList<>();
  private static final HttpClient HTTP =
      HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
  private static ConfigurableApplicationContext app;
  private static String base;
  private static int port;
  private static Bff bff;

  private static Token<ExternalClient, ExternalUser> token(
      String value, String user, String scope) {
    return Token.<ExternalClient, ExternalUser>builder(Secret.of(value), new ExternalClient("spa"))
        .user(new ExternalUser(user, user))
        .scope(Scope.parse(scope))
        .build();
  }

  private static ExternalAuthParts stubParts() {
    Map<String, Token<ExternalClient, ExternalUser>> tokens =
        Map.of(
            "user-token", token("user-token", "user-1", "read write"),
            "admin-token", token("admin-token", "user-admin", "read write admin"),
            "session-access-token", token("session-access-token", "user-1", "read write"));
    TokenReader<ExternalClient, ExternalUser> reader = tokens::get;
    HttpTransport api =
        (request, limits) -> {
          FORWARDED.add(
              new Forwarded(
                  request.method(),
                  request.uri().toString(),
                  request.headers().first("authorization").orElse(null)));
          return HttpResponse.of(
              200,
              HttpHeaders.of("content-type", "application/json"),
              "{\"message\":\"from the api service\"}");
        };
    return new ExternalAuthParts(reader, api);
  }

  private static ConfigurableApplicationContext startWith(Map<String, String> env) {
    ExternalAuthConfig config = ExternalAuthConfig.fromEnv(env::get);
    return ExternalAuthApp.start(config, stubParts());
  }

  @BeforeAll
  static void start() throws Exception {
    try (ServerSocket socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    }
    app = startWith(Map.of("PORT", Integer.toString(port)));
    base = "http://127.0.0.1:" + port;
    bff = app.getBean(Bff.class);
  }

  @AfterAll
  static void stop() {
    app.close();
  }

  @BeforeEach
  void clearForwarded() {
    FORWARDED.clear();
  }

  record Res(int status, java.net.http.HttpHeaders headers, String body) {
    String header(String name) {
      return headers.firstValue(name).orElse("");
    }
  }

  private static Res send(String method, String path, @Nullable String cookie, boolean csrf)
      throws Exception {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(base + path))
            .method(method, HttpRequest.BodyPublishers.noBody());
    if (cookie != null) {
      request.header("Cookie", cookie);
    }
    if (csrf) {
      request.header("x-csrf", "1");
    }
    java.net.http.HttpResponse<String> response =
        HTTP.send(request.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
    return new Res(response.statusCode(), response.headers(), response.body());
  }

  private static Res get(String path, @Nullable String cookie) throws Exception {
    return send("GET", path, cookie, true);
  }

  private static String session(String accessToken, String sub) throws Exception {
    Map<String, @Nullable Object> user = new HashMap<>();
    user.put("sub", sub);
    return BffTesting.createTestSession(
        bff,
        TestSession.DEFAULTS
            .withTokens(new ClientToken(Secret.of(accessToken), "Bearer", null, null, null, null))
            .withUser(user));
  }

  @Test
  void theHomePageOffersSignIn() throws Exception {
    Res res = send("GET", "/", null, false);
    assertEquals(200, res.status());
    assertTrue(res.body().contains("App with external auth"));
    assertTrue(res.body().contains("action=\"/auth/login\""));
    assertTrue(res.body().contains(">Sign in<"));
  }

  @Test
  void theHomePageExplainsPairingWithTheLocalIdentityProvider() throws Exception {
    Res res = send("GET", "/", null, false);
    assertTrue(res.body().contains("app-with-own-auth"));
    assertTrue(res.body().contains("port 8001"));
  }

  @Test
  void theSessionIsSignedOutWithoutACookie() throws Exception {
    Res res = get("/auth/session", null);
    assertEquals(200, res.status());
    assertTrue(res.body().contains("\"isAuthenticated\":false"), res.body());
    assertTrue(res.body().contains("\"user\":null"), res.body());
  }

  @Test
  void loginRedirectsToTheIdentityProvidersAuthorizationEndpoint() throws Exception {
    Res res = send("POST", "/auth/login?return_to=/welcome", null, false);
    assertEquals(302, res.status(), res.body());
    String location = res.header("location");
    assertTrue(location.startsWith("http://127.0.0.1:8001/oauth2/authorize?"), location);
    assertTrue(location.contains("client_id=spa"), location);
    assertTrue(
        location.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A" + port + "%2Fauth%2Fcallback"),
        location);
  }

  @Test
  void loginFollowsTheConfiguredIdentityProvider() throws Exception {
    int other;
    try (ServerSocket socket = new ServerSocket(0)) {
      other = socket.getLocalPort();
    }
    ConfigurableApplicationContext second =
        startWith(
            Map.of("PORT", Integer.toString(other), "IDP_BASE_URL", "https://id.example.com"));
    try {
      java.net.http.HttpResponse<String> res =
          HTTP.send(
              HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + other + "/auth/login"))
                  .POST(HttpRequest.BodyPublishers.noBody())
                  .build(),
              java.net.http.HttpResponse.BodyHandlers.ofString());
      String location = res.headers().firstValue("location").orElse("");
      assertTrue(location.startsWith("https://id.example.com/oauth2/authorize?"), location);
    } finally {
      second.close();
    }
  }

  @Test
  void meNeedsASession() throws Exception {
    assertEquals(401, get("/api/me", null).status());
  }

  @Test
  void meAnswersForASessionWhoseTokenIsActive() throws Exception {
    Res res = get("/api/me", session("user-token", "user-1"));
    assertEquals(200, res.status(), res.body());
    assertTrue(res.body().contains("\"sub\":\"user-1\""), res.body());
    assertTrue(res.body().contains("\"client\":\"spa\""), res.body());
    assertTrue(res.body().contains("\"scope\":\"read write\""), res.body());
  }

  @Test
  void adminRefusesATokenWithoutAdminScope() throws Exception {
    Res res = get("/api/admin", session("user-token", "user-1"));
    assertEquals(403, res.status());
    assertTrue(res.header("www-authenticate").contains("insufficient_scope"));
  }

  @Test
  void adminAnswersForAnAdminToken() throws Exception {
    Res res = get("/api/admin", session("admin-token", "user-admin"));
    assertEquals(200, res.status(), res.body());
    assertTrue(res.body().contains("\"sub\":\"user-admin\""), res.body());
    assertTrue(res.body().contains("admin\""), res.body());
  }

  @Test
  void writeAnswersForATokenWithWriteScope() throws Exception {
    Res res = get("/api/write", session("user-token", "user-1"));
    assertEquals(200, res.status(), res.body());
    assertTrue(res.body().contains("Required scope: write."), res.body());
  }

  @Test
  void meRefusesATokenTheIdentityProviderCallsInactive() throws Exception {
    assertEquals(401, get("/api/me", session("unknown-token", "anyone")).status());
  }

  @Test
  void protectedRoutesRefuseASessionCookieWithoutTheCsrfHeader() throws Exception {
    Res res = send("GET", "/api/me", session("user-token", "user-1"), false);
    assertEquals(403, res.status());
    assertTrue(res.body().contains("csrf_validation_failed"), res.body());
  }

  @Test
  void remoteApiNeedsASessionAndNeverCallsTheApiService() throws Exception {
    Res res = get("/remote-api/private", null);
    assertEquals(401, res.status());
    assertTrue(res.header("www-authenticate").contains("invalid_token"));
    assertTrue(res.body().contains("\"error\":\"invalid_token\""), res.body());
    assertTrue(FORWARDED.isEmpty());
  }

  @Test
  void remoteApiRefusesASessionCookieWithoutTheCsrfHeader() throws Exception {
    Res res = send("GET", "/remote-api/private", session("user-token", "user-1"), false);
    assertEquals(403, res.status());
    assertTrue(res.body().contains("csrf_validation_failed"), res.body());
    assertTrue(FORWARDED.isEmpty());
  }

  @Test
  void remoteApiForwardsTheSessionsAccessTokenToTheApiService() throws Exception {
    Res res = get("/remote-api/private?verbose=1", session("session-access-token", "user-1"));
    assertEquals(200, res.status(), res.body());
    assertEquals("{\"message\":\"from the api service\"}", res.body());
    assertEquals(
        List.of(
            new Forwarded(
                "GET",
                "http://127.0.0.1:8002/api/private?verbose=1",
                "Bearer session-access-token")),
        FORWARDED);
  }

  @Test
  void configDefaultsPairWithTheLocalExamples() {
    ExternalAuthConfig config = ExternalAuthConfig.fromEnv(name -> null);
    assertEquals(8003, config.port());
    assertEquals("http://127.0.0.1:8003", config.publicUrl());
    assertEquals("http://127.0.0.1:8001", config.idpBaseUrl());
    assertEquals("spa", config.idpClientId());
    assertEquals("spa-secret", config.idpClientSecret().expose());
    assertEquals("http://127.0.0.1:8002/api", config.apiServiceUrl());
  }

  @Test
  void configReducesOriginsAndTrimsTheApiServiceUrl() {
    Map<String, String> env =
        Map.of(
            "PORT", "9000",
            "PUBLIC_URL", "https://app.example.com/ignored/path",
            "IDP_BASE_URL", "https://id.example.com/",
            "API_SERVICE_URL", "https://api.example.com/v1/");
    ExternalAuthConfig config = ExternalAuthConfig.fromEnv(env::get);
    assertEquals(9000, config.port());
    assertEquals("https://app.example.com", config.publicUrl());
    assertEquals("https://id.example.com", config.idpBaseUrl());
    assertEquals("https://api.example.com/v1", config.apiServiceUrl());
  }

  @Test
  void configReportsEveryMalformedVariable() {
    Map<String, String> env =
        Map.of(
            "PORT", "http",
            "HOST", "localhost",
            "IDP_BASE_URL", "ftp://id.example.com",
            "API_SERVICE_URL", "not a url");
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> ExternalAuthConfig.fromEnv(env::get));
    List<String> problems = List.of(e.getMessage().split("\n", -1)).subList(1, 5);
    for (String name : List.of("PORT", "HOST", "IDP_BASE_URL", "API_SERVICE_URL")) {
      assertTrue(problems.stream().anyMatch(p -> p.startsWith(name)), e.getMessage());
    }
    assertFalse(e.getMessage().contains("PUBLIC_URL"));
  }
}
