package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.identity.AuthenticatedAction;
import com.udibo.oauth2.identity.DeliveryHooks;
import com.udibo.oauth2.identity.DeliveryMessage;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityPaths;
import com.udibo.oauth2.identity.IdentityRoutes;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** The identity routes, ported from TypeScript's {@code honoIdentityRoutes} tests. */
class IdentityRoutesTest {
  private static final String SESSION_HEADER = "x-test-session-user";
  private static final String ORIGIN = "http://localhost";

  /** A table store that also records the profiles it was handed and what it verified. */
  static final class Recording implements IdentityUserStore<TableIdentityUserStore.User> {
    final TableIdentityUserStore table = new TableIdentityUserStore();
    final List<Map<String, Object>> profiles = new ArrayList<>();
    final List<List<@Nullable String>> verified = new ArrayList<>();
    @Nullable IdentityException failCreate;

    @Override
    public TableIdentityUserStore.User create(
        Map<String, Object> profile, PasswordCredential credential) throws Exception {
      IdentityException failure = failCreate;
      if (failure != null) {
        throw failure;
      }
      profiles.add(profile);
      Map<String, Object> keyed = new LinkedHashMap<>(profile);
      keyed.putIfAbsent("identifier", String.valueOf(profile.get("email")));
      return table.create(keyed, credential);
    }

    @Override
    public Optional<TableIdentityUserStore.User> findByIdentifier(String identifier) {
      return table.findByIdentifier(identifier);
    }

    @Override
    public Optional<TableIdentityUserStore.User> findByEmail(String email) {
      return table.findByEmail(email);
    }

    @Override
    public Optional<String> emailOf(TableIdentityUserStore.User user) {
      return table.emailOf(user);
    }

    @Override
    public Optional<PasswordCredential> getCredential(String userId) {
      return table.getCredential(userId);
    }

    @Override
    public void setCredential(String userId, PasswordCredential credential) throws Exception {
      table.setCredential(userId, credential);
    }

    @Override
    public int resetCredential(String userId, PasswordCredential credential) throws Exception {
      return table.resetCredential(userId, credential);
    }

    @Override
    public boolean replaceCredential(
        String userId,
        @Nullable PasswordCredential expected,
        PasswordCredential replacement,
        @Nullable ReplaceCredentialBinding binding)
        throws Exception {
      return table.replaceCredential(userId, expected, replacement, binding);
    }

    @Override
    public void markEmailVerified(String userId, @Nullable String email) {
      verified.add(Arrays.asList(userId, email));
      table.markEmailVerified(userId, email);
    }

    @Override
    public Optional<Secret> getLegacyCredential(String userId) {
      return table.getLegacyCredential(userId);
    }

    @Override
    public void clearLegacyCredential(String userId) {
      table.clearLegacyCredential(userId);
    }
  }

  /** One app's routes, the service under them and what they sent. */
  static final class App {
    final Recording store = new Recording();
    final List<DeliveryMessage> sent = new ArrayList<>();
    final IdentityService<TableIdentityUserStore.User> service;
    final IdentityRoutes<TableIdentityUserStore.User> routes;

    App(
        boolean withAuthHook,
        boolean withSession,
        java.util.function.Consumer<IdentityRoutes.Builder<TableIdentityUserStore.User>> tune) {
      ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
      service =
          IdentityService.builder(store)
              .tokens(new TokenFlowService(new MemoryTokenFlowStore(), clock))
              .passwords(new PasswordIdentityService(1000))
              .sleeper(duration -> {})
              .delivery(
                  DeliveryHooks.builder()
                      .sendPasswordReset(sent::add)
                      .sendEmailVerification(sent::add)
                      .build())
              .clock(clock)
              .build();
      IdentityRoutes.Builder<TableIdentityUserStore.User> builder =
          IdentityRoutes.builder(service).paths(IdentityPaths.DEFAULTS.under("/auth"));
      if (withAuthHook) {
        builder.onAuthenticated((request, user, action) ->
            json(200, Map.of("action", action.value(), "userId", user.id())));
      }
      if (withSession) {
        builder.sessionUserId(request -> request.headers().first(SESSION_HEADER).orElse(null));
      }
      tune.accept(builder);
      routes = builder.build();
    }

    App() {
      this(true, true, b -> {});
    }

    Reply post(String path, @Nullable String contentType, byte[] body, String... headers)
        throws Exception {
      HttpRequest.Builder request = HttpRequest.builder("POST", URI.create(ORIGIN + path));
      if (contentType != null) {
        request.header("Content-Type", contentType);
      }
      for (int i = 0; i < headers.length; i += 2) {
        request.header(headers[i], headers[i + 1]);
      }
      if (body.length > 0) {
        request.body(body);
      }
      return reply(routes.handle(path, request.build()));
    }

    Reply postJson(String path, @Nullable Object body, String... headers) throws Exception {
      return post(
          path, "application/json", Json.write(body).getBytes(StandardCharsets.UTF_8), headers);
    }

    Reply postForm(String path, String body, String... headers) throws Exception {
      return post(
          path,
          "application/x-www-form-urlencoded",
          body.getBytes(StandardCharsets.UTF_8),
          headers);
    }

    TableIdentityUserStore.User signUp(String email) throws Exception {
      return service.signUp(Secret.of("hunter2hunter2"), Map.of("email", email));
    }

    String verificationToken(TableIdentityUserStore.User user, String email) throws Exception {
      service.requestEmailVerification(user.id(), email);
      return sent.get(sent.size() - 1).token().expose();
    }
  }

  record Reply(int status, HttpHeaders headers, @Nullable Object body) {
    @Nullable Object get(String name) {
      return body instanceof Map<?, ?> map ? map.get(name) : null;
    }
  }

  static HttpResponse json(int status, Object body) {
    return HttpResponse.of(
        status, HttpHeaders.of("Content-Type", "application/json"), Json.write(body));
  }

  static Reply reply(HttpResponse response) {
    String text = response.bodyText();
    return new Reply(
        response.status(), response.headers(), text.isEmpty() ? null : Json.parse(text));
  }

  @Test
  void signUpHandsTheUserToTheHookAndSignInChecksThePassword() throws Exception {
    App app = new App();
    Reply signUp =
        app.postJson("/auth/signup", Map.of("password", "hunter2hunter2", "email", "a@b.co"));
    assertEquals(200, signUp.status(), String.valueOf(signUp.body()));
    assertEquals("signUp", signUp.get("action"));
    Reply ok =
        app.postJson("/auth/signin", Map.of("identifier", "a@b.co", "password", "hunter2hunter2"));
    assertEquals(200, ok.status());
    assertEquals("signIn", ok.get("action"));
    Reply bad = app.postJson("/auth/signin", Map.of("identifier", "a@b.co", "password", "wrong"));
    assertEquals(401, bad.status());
    assertEquals(Map.of("error", "invalid_credentials"), bad.body());
  }

  @Test
  void aResetRequestIsAlwaysOkAndAResetSpendsTheToken() throws Exception {
    App app = new App();
    app.postJson("/auth/signup", Map.of("password", "oldpassword1", "email", "a@b.co"));
    Reply unknown = app.postJson("/auth/password/reset-request", Map.of("email", "ghost@b.co"));
    assertEquals(200, unknown.status());
    assertEquals(Map.of("ok", true), unknown.body());
    assertEquals(0, app.sent.size());
    assertEquals(
        200, app.postJson("/auth/password/reset-request", Map.of("email", "a@b.co")).status());
    assertEquals(1, app.sent.size());
    String token = app.sent.get(0).token().expose();
    assertEquals(
        200,
        app.postJson("/auth/password/reset", Map.of("token", token, "password", "newpassword1"))
            .status());
    assertEquals(
        200,
        app.postJson("/auth/signin", Map.of("identifier", "a@b.co", "password", "newpassword1"))
            .status());
    Reply replay =
        app.postJson("/auth/password/reset", Map.of("token", token, "password", "again12345"));
    assertEquals(400, replay.status());
    assertEquals(Map.of("error", "invalid_token"), replay.body());
  }

  @Test
  void emailVerifySpendsAValidTokenAndRefusesABadOne() throws Exception {
    App app = new App();
    TableIdentityUserStore.User user = app.signUp("a@b.co");
    String token = app.verificationToken(user, "a@b.co");
    Reply ok =
        app.postJson("/auth/email/verify", Map.of("token", token), SESSION_HEADER, user.id());
    assertEquals(Map.of("ok", true, "userId", user.id()), ok.body());
    assertEquals(List.of(Arrays.asList(user.id(), "a@b.co")), app.store.verified);
    Reply bad =
        app.postJson("/auth/email/verify", Map.of("token", "nope"), SESSION_HEADER, user.id());
    assertEquals(400, bad.status());
    assertEquals(Map.of("error", "token_invalid"), bad.body());
  }

  @Test
  void emailVerifyAsksARequestWithNoSessionToSignInAndKeepsTheToken() throws Exception {
    App app = new App();
    TableIdentityUserStore.User user = app.signUp("a@b.co");
    String token = app.verificationToken(user, "a@b.co");
    for (int attempt = 0; attempt < 2; attempt++) {
      Reply refused = app.postJson("/auth/email/verify", Map.of("token", token));
      assertEquals(401, refused.status());
      assertEquals(Map.of("error", "sign_in_required"), refused.body());
    }
    assertEquals(List.of(), app.store.verified);
    Reply ok =
        app.postJson("/auth/email/verify", Map.of("token", token), SESSION_HEADER, user.id());
    assertEquals(Map.of("ok", true, "userId", user.id()), ok.body());
  }

  @Test
  void emailVerifyRefusesAnotherAccountsSessionAndKeepsTheToken() throws Exception {
    App app = new App();
    TableIdentityUserStore.User owner = app.signUp("a@b.co");
    TableIdentityUserStore.User other = app.signUp("other@b.co");
    String token = app.verificationToken(owner, "a@b.co");
    Reply refused =
        app.postJson("/auth/email/verify", Map.of("token", token), SESSION_HEADER, other.id());
    assertEquals(403, refused.status());
    assertEquals(Map.of("error", "wrong_account"), refused.body());
    assertEquals(List.of(), app.store.verified);
    Reply ok =
        app.postJson("/auth/email/verify", Map.of("token", token), SESSION_HEADER, owner.id());
    assertEquals(Map.of("ok", true, "userId", owner.id()), ok.body());
  }

  @Test
  void acceptsFormEncodedBodies() throws Exception {
    App app = new App();
    assertEquals(
        200, app.postForm("/auth/signup", "password=hunter2hunter2&email=f%40b.co").status());
    assertEquals("f@b.co", app.store.profiles.get(0).get("email"));
  }

  @Test
  void answersAnIdentityExceptionWithItsCode() throws Exception {
    App app = new App();
    app.store.failCreate = new IdentityException(IdentityErrorCode.IDENTIFIER_TAKEN);
    Reply taken =
        app.postJson("/auth/signup", Map.of("password", "hunter2hunter2", "email", "dupe@b.co"));
    assertEquals(409, taken.status());
    assertEquals(Map.of("error", "identifier_taken"), taken.body());
  }

  @Test
  void writesRetryAfterInWholeSecondsRoundedUp() throws Exception {
    App app = new App(false, false, b -> {});
    IdentityRoutes<TableIdentityUserStore.User> limited =
        IdentityRoutes.builder(app.service)
            .onAuthenticated((request, user, action) -> {
              throw IdentityException.rateLimited(Duration.ofMillis(1500));
            })
            .build();
    app.signUp("r@b.co");
    HttpResponse response =
        limited.handle(
            "/signin",
            HttpRequest.builder("POST", URI.create(ORIGIN + "/signin"))
                .header("Content-Type", "application/json")
                .body("{\"identifier\":\"r@b.co\",\"password\":\"hunter2hunter2\"}")
                .build());
    assertEquals(429, response.status());
    assertEquals(Optional.of("2"), response.headers().first("Retry-After"));
    assertEquals("{\"error\":\"rate_limited\"}", response.bodyText());
  }

  @Test
  void coercesANumericJsonPasswordSoThePolicyAppliesToIt() throws Exception {
    App app = new App();
    Reply weak = app.postJson("/auth/signup", Map.of("password", 12345L, "email", "n@b.co"));
    assertEquals(422, weak.status());
    assertEquals(Map.of("error", "weak_password"), weak.body());
    assertEquals(
        401,
        app.postJson("/auth/signin", Map.of("identifier", "n@b.co", "password", "12345")).status());
  }

  @Test
  void hashesAnObjectPasswordAsJavaScriptWritesIt() throws Exception {
    App app = new App();
    Reply created =
        app.postJson("/auth/signup", Map.of("password", Map.of("length", 12L), "email", "o@b.co"));
    assertEquals(200, created.status(), String.valueOf(created.body()));
    assertEquals(
        200,
        app.postJson("/auth/signin", Map.of("identifier", "o@b.co", "password", "[object Object]"))
            .status());
  }

  @Test
  void refusesAnArrayPasswordByItsJoinedLength() throws Exception {
    App app = new App(true, true, b -> b.maxBodyBytes(2 * 1024 * 1024));
    List<String> parts = new ArrayList<>();
    for (int i = 0; i < 10; i++) {
      parts.add("a".repeat(100_000));
    }
    Reply weak = app.postJson("/auth/signup", Map.of("password", parts, "email", "arr@b.co"));
    assertEquals(422, weak.status());
    assertEquals(Map.of("error", "weak_password"), weak.body());
  }

  @Test
  void writesJsonValuesAsJavaScriptsStringDoes() throws Exception {
    App app = new App();
    app.signUp("j@b.co");
    for (Object identifier :
        List.<Object>of(
            List.of("j@b.co"),
            Arrays.asList(null, "x"),
            true,
            new java.math.BigDecimal("1.5"),
            new java.math.BigDecimal("1e21"),
            new java.math.BigDecimal("100"),
            Map.of("a", 1L))) {
      Reply refused =
          app.postJson("/auth/signin", Map.of("identifier", identifier, "password", "wrong-one"));
      assertEquals(401, refused.status(), String.valueOf(identifier));
    }
    assertEquals(
        200,
        app.postJson(
                "/auth/signin",
                Map.of("identifier", List.of("j@b.co"), "password", "hunter2hunter2"))
            .status(),
        "a one-element array reads as its element");
  }

  @Test
  void leavesProfileFieldsAtTheirJsonTypes() throws Exception {
    App app = new App();
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("password", "hunter2hunter2");
    body.put("email", "p@b.co");
    body.put("emailVerified", false);
    body.put("age", 41L);
    body.put("nickname", null);
    body.put("address", Map.of("city", "Portland"));
    body.put("tags", List.of("a", "b"));
    assertEquals(200, app.postJson("/auth/signup", body).status());
    assertEquals(
        Map.of(
            "email",
            "p@b.co",
            "emailVerified",
            false,
            "age",
            41L,
            "address",
            Map.of("city", "Portland"),
            "tags",
            List.of("a", "b")),
        app.store.profiles.get(0),
        "a null field is left out, since a Java profile holds no nulls");
  }

  @Test
  void ignoresAJsonBodyThatIsNotAnObject() throws Exception {
    App app = new App();
    for (String body : List.of("[\"password\"]", "\"password\"", "42", "null", "{not json")) {
      Reply refused =
          app.post("/auth/signup", "application/json", body.getBytes(StandardCharsets.UTF_8));
      assertEquals(400, refused.status(), body);
      assertEquals(Map.of("error", "invalid_request"), refused.body());
    }
    assertEquals(400, app.post("/auth/signup", null, new byte[0]).status());
  }

  @Test
  void servesSignUpAndSignInOnlyWithTheHook() throws Exception {
    App app = new App(false, true, b -> {});
    assertEquals(404, app.postJson("/auth/signup", Map.of("password", "x")).status());
    assertEquals(404, app.postJson("/auth/signin", Map.of("identifier", "a")).status());
    assertEquals(
        200, app.postJson("/auth/password/reset-request", Map.of("email", "x@y.co")).status());
    assertFalse(app.routes.servesSignUpAndSignIn());
    assertEquals(
        List.of("/auth/password/reset-request", "/auth/password/reset", "/auth/email/verify"),
        app.routes.servedPaths());
  }

  @Test
  void servesEmailVerifyOnlyWithTheSessionReader() throws Exception {
    App app = new App(true, false, b -> {});
    TableIdentityUserStore.User user = app.signUp("a@b.co");
    String token = app.verificationToken(user, "a@b.co");
    assertEquals(404, app.postJson("/auth/email/verify", Map.of("token", token)).status());
    assertEquals(List.of(), app.store.verified);
    assertFalse(app.routes.servesVerifyEmail());
  }

  @Test
  void answersAnotherMethodWith405() throws Exception {
    App app = new App();
    HttpResponse get =
        app.routes.handle("/auth/signin", HttpRequest.get(URI.create(ORIGIN + "/auth/signin")));
    assertEquals(405, get.status());
    assertEquals(Optional.of("POST"), get.headers().first("Allow"));
  }

  @Test
  void refusesPathsTwoRoutesShareAndMalformedPaths() {
    App app = new App();
    IdentityRoutes.Builder<TableIdentityUserStore.User> builder =
        IdentityRoutes.builder(app.service)
            .paths(IdentityPaths.DEFAULTS.withResetPassword("/password/reset-request"));
    assertThrows(IllegalArgumentException.class, builder::build);
    assertThrows(IllegalArgumentException.class, () -> IdentityPaths.DEFAULTS.withSignIn("signin"));
    assertThrows(IllegalArgumentException.class, () -> IdentityPaths.DEFAULTS.under("/auth/"));
    assertThrows(
        IllegalArgumentException.class, () -> IdentityRoutes.builder(app.service).maxBodyBytes(0));
    IdentityPaths moved =
        IdentityPaths.DEFAULTS
            .withSignUp("/a")
            .withSignIn("/b")
            .withRequestPasswordReset("/c")
            .withResetPassword("/d")
            .withVerifyEmail("/e");
    assertEquals(new IdentityPaths("/a", "/b", "/c", "/d", "/e"), moved);
    assertTrue(app.routes.toString().contains("csrf=true"));
    assertEquals("signIn", AuthenticatedAction.SIGN_IN.value());
  }

  @Nested
  class CrossSiteProtection {
    private final App app = new App();

    private int status(String... headers) throws Exception {
      return app.postJson("/auth/password/reset-request", Map.of("email", "x@y.co"), headers)
          .status();
    }

    @Test
    void refusesAFormPostTheBrowserReportsAsCrossSite() throws Exception {
      Reply refused =
          app.postForm(
              "/auth/signin",
              "identifier=a&password=b",
              "Sec-Fetch-Site",
              "cross-site",
              "Origin",
              "https://evil.example");
      assertEquals(403, refused.status());
      assertEquals(Map.of("error", "forbidden_origin"), refused.body());
    }

    @Test
    void refusesASiblingSiteOfTheSameRegistrableDomain() throws Exception {
      assertEquals(403, status("Sec-Fetch-Site", "same-site", "Origin", "https://evil.localhost"));
    }

    @Test
    void acceptsSameOriginAndDirectNavigation() throws Exception {
      assertEquals(200, status("Sec-Fetch-Site", "same-origin", "Origin", ORIGIN));
      assertEquals(200, status("Sec-Fetch-Site", "none"));
    }

    @Test
    void acceptsACallerThatSendsNeitherHeader() throws Exception {
      assertEquals(200, status());
    }

    @Test
    void fallsBackToTheOriginHostAllowingAnHttpsPageInFrontOfHttpRoutes() throws Exception {
      assertEquals(200, status("Origin", ORIGIN));
      assertEquals(200, status("Origin", "https://localhost"));
      assertEquals(200, status("Origin", "http://localhost:80"));
      assertEquals(403, status("Origin", "http://localhost:8080"));
      assertEquals(403, status("Origin", "https://evil.example"));
    }

    @Test
    void refusesAnHttpOriginForRoutesServedOverHttps() throws Exception {
      HttpResponse refused =
          app.routes.handle(
              "/auth/password/reset-request",
              HttpRequest.builder(
                      "POST", URI.create("https://localhost/auth/password/reset-request"))
                  .header("Origin", "http://localhost")
                  .header("Content-Type", "application/json")
                  .body("{\"email\":\"x@y.co\"}")
                  .build());
      assertEquals(403, refused.status());
    }

    @Test
    void refusesAnOpaqueOrMalformedOrigin() throws Exception {
      assertEquals(403, status("Origin", "null"));
      assertEquals(403, status("Origin", "http://[bad"));
    }

    @Test
    void acceptsAnAllowListedOrigin() throws Exception {
      App allowing = new App(true, true, b -> b.allowedOrigins("https://app.example"));
      Reply accepted =
          allowing.postJson(
              "/auth/password/reset-request",
              Map.of("email", "x@y.co"),
              "Sec-Fetch-Site",
              "cross-site",
              "Origin",
              "https://app.example");
      assertEquals(200, accepted.status());
      assertEquals(
          200,
          allowing
              .postJson(
                  "/auth/password/reset-request",
                  Map.of("email", "x@y.co"),
                  "Origin",
                  "https://app.example")
              .status());
    }

    @Test
    void appliesNoGuardWhenTurnedOff() throws Exception {
      App open = new App(true, true, IdentityRoutes.Builder::withoutCsrf);
      assertEquals(
          200,
          open.postJson(
                  "/auth/password/reset-request",
                  Map.of("email", "x@y.co"),
                  "Sec-Fetch-Site",
                  "cross-site",
                  "Origin",
                  "https://evil.example")
              .status());
      assertTrue(open.routes.toString().contains("csrf=false"));
    }

    @Test
    void leavesSafeMethodsToTheRouter() throws Exception {
      HttpResponse get =
          app.routes.handle(
              "/auth/signin",
              HttpRequest.builder("GET", URI.create(ORIGIN + "/auth/signin"))
                  .header("Sec-Fetch-Site", "cross-site")
                  .build());
      assertEquals(405, get.status());
    }
  }

  @Nested
  class BodyLimit {
    @Test
    void answersABodyOverTheLimitWith413WithoutCallingTheService() throws Exception {
      App app = new App(true, true, b -> b.maxBodyBytes(64));
      for (String path :
          List.of(
              "/auth/signup",
              "/auth/signin",
              "/auth/password/reset-request",
              "/auth/password/reset",
              "/auth/email/verify")) {
        Reply refused =
            app.post(
                path,
                "application/json",
                ("{\"email\":\"" + "a".repeat(100) + "\"}").getBytes(StandardCharsets.UTF_8));
        assertEquals(413, refused.status(), path);
        assertEquals(Map.of("error", "invalid_request"), refused.body());
      }
      assertEquals(List.of(), app.store.profiles);
      assertEquals(List.of(), app.sent);
    }

    @Test
    void signsUpWithABodyOfExactlyTheDefaultLimit() throws Exception {
      App app = new App();
      String prefix = "{\"password\":\"hunter2hunter2\",\"email\":\"big@b.co\",\"pad\":\"";
      String suffix = "\"}";
      String pad =
          "x".repeat(IdentityRoutes.DEFAULT_MAX_BODY_BYTES - prefix.length() - suffix.length());
      byte[] body = (prefix + pad + suffix).getBytes(StandardCharsets.UTF_8);
      assertEquals(IdentityRoutes.DEFAULT_MAX_BODY_BYTES, body.length);
      assertEquals(200, app.post("/auth/signup", "application/json", body).status());
      byte[] over = (prefix + pad + "x" + suffix).getBytes(StandardCharsets.UTF_8);
      assertEquals(413, app.post("/auth/signup", "application/json", over).status());
    }
  }
}
