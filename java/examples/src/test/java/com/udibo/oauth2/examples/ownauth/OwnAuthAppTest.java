package com.udibo.oauth2.examples.ownauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.SessionData;
import com.udibo.oauth2.crypto.Crypto;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Drives the running app over HTTP: the sign-in pages, consent, the BFF, the protected API and the
 * device flow. The cases follow the TypeScript and Rust examples' tests.
 */
class OwnAuthAppTest {
  private static ConfigurableApplicationContext app;
  private static String base;
  private static Bff bff;
  private static IdpSessions idp;
  private static final HttpClient HTTP =
      HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

  @BeforeAll
  static void start() throws Exception {
    int port;
    try (ServerSocket socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    }
    Map<String, String> env = new HashMap<>();
    env.put("PORT", Integer.toString(port));
    app = OwnAuthApp.start(OwnAuthConfig.fromEnv(env::get));
    base = "http://127.0.0.1:" + port;
    bff = app.getBean(Bff.class);
    idp = app.getBean(IdpSessions.class);
  }

  @AfterAll
  static void stop() {
    app.close();
  }

  /** A response, with helpers for the parts the tests read. */
  record Res(int status, Map<String, List<String>> headers, String body) {
    String location() {
      List<String> values = headers.getOrDefault("location", List.of());
      assertFalse(values.isEmpty(), "no Location header; status " + status + ": " + body);
      return values.get(0);
    }

    @Nullable String cookie(String name) {
      for (String header : headers.getOrDefault("set-cookie", List.of())) {
        String pair = header.split(";", 2)[0];
        int eq = pair.indexOf('=');
        if (eq > 0 && pair.substring(0, eq).equals(name)) {
          return pair.substring(eq + 1);
        }
      }
      return null;
    }

    String requireCookie(String name) {
      String value = cookie(name);
      assertNotNull(value, "no " + name + " cookie: " + headers);
      return value;
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private static String form(String... fields) {
    List<String> pairs = new ArrayList<>();
    for (int i = 0; i < fields.length; i += 2) {
      pairs.add(encode(fields[i]) + "=" + encode(fields[i + 1]));
    }
    return String.join("&", pairs);
  }

  /** The path and query of {@code url}, which may already be a path. */
  private static String toPath(String url) {
    URI uri = URI.create(url);
    return uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
  }

  private static @Nullable String queryParam(String url, String name) {
    String query = URI.create(url).getRawQuery();
    if (query == null) {
      return null;
    }
    for (String pair : query.split("&", -1)) {
      int eq = pair.indexOf('=');
      if (eq > 0 && URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8).equals(name)) {
        return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      }
    }
    return null;
  }

  private static String authorizeQuery(String html) {
    String marker = "name=\"authorize_query\" value=\"";
    int start = html.indexOf(marker);
    assertTrue(start >= 0, "the consent page is missing authorize_query: " + html);
    start += marker.length();
    return html.substring(start, html.indexOf('"', start)).replace("&amp;", "&");
  }

  private static Res send(
      String method, String path, @Nullable String cookie, @Nullable String body, String... headers)
      throws Exception {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(base + path))
            .method(
                method,
                body == null
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(body));
    if (cookie != null) {
      request.header("Cookie", cookie);
    }
    if (body != null) {
      request.header("Content-Type", "application/x-www-form-urlencoded");
    }
    for (int i = 0; i < headers.length; i += 2) {
      request.header(headers[i], headers[i + 1]);
    }
    HttpResponse<String> response =
        HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    Map<String, List<String>> lower = new HashMap<>();
    response
        .headers()
        .map()
        .forEach((name, values) -> lower.put(name.toLowerCase(Locale.ROOT), values));
    return new Res(response.statusCode(), lower, response.body());
  }

  private static Res get(String path, @Nullable String cookie) throws Exception {
    return send("GET", path, cookie, null);
  }

  private static Res post(String path, @Nullable String cookie, String... fields) throws Exception {
    return send("POST", path, cookie, form(fields));
  }

  private static Res postEmpty(String path, @Nullable String cookie) throws Exception {
    return send("POST", path, cookie, null);
  }

  private static Res api(String path, String session) throws Exception {
    return send("GET", path, bff.cookieName() + "=" + session, null, "x-csrf", "1");
  }

  private static Res signIn(String username, String returnTo) throws Exception {
    return post(
        "/login", null, "username", username, "password", "password", "return_to", returnTo);
  }

  /** Where the sign-in stops: the redirect to the callback, with the code minted. */
  record Pending(String callbackPath, String loginState, String idpSession) {}

  /** Signs in through the login form and consent, stopping before the code is exchanged. */
  private static Pending authorizeThroughLoginForm(String username, String consent)
      throws Exception {
    Res login = postEmpty("/auth/login?return_to=" + encode("/welcome"), null);
    assertEquals(302, login.status());
    String loginState = login.requireCookie(bff.loginStateCookieName());

    Res redirect = get(toPath(login.location()), null);
    assertEquals(302, redirect.status(), redirect.body());
    String loginUrl = redirect.location();
    assertTrue(loginUrl.startsWith("/login?return_to="), loginUrl);
    String returnTo = queryParam(loginUrl, "return_to");
    assertNotNull(returnTo);

    Res submit = signIn(username, returnTo);
    assertEquals(302, submit.status(), submit.body());
    String idpSession = submit.requireCookie(IdpSessions.COOKIE);
    String idpCookie = IdpSessions.COOKIE + "=" + idpSession;

    Res page = get(toPath(submit.location()), idpCookie);
    assertEquals(200, page.status(), page.body());
    Res decided =
        post(
            "/consent",
            idpCookie,
            "decision",
            consent,
            "authorize_query",
            authorizeQuery(page.body()));
    assertEquals(302, decided.status());
    String consentId = decided.requireCookie(Consents.COOKIE);

    Res authorize =
        get(toPath(decided.location()), idpCookie + "; " + Consents.COOKIE + "=" + consentId);
    assertEquals(302, authorize.status(), authorize.body());
    String callback = authorize.location();
    assertTrue(callback.contains("/auth/callback"), callback);
    return new Pending(toPath(callback), loginState, idpSession);
  }

  private static Res followCallback(Pending pending) throws Exception {
    return get(pending.callbackPath(), bff.loginStateCookieName() + "=" + pending.loginState());
  }

  /** A signed-in page: the BFF session cookie value and the IDP session. */
  record Session(String session, String idpSession) {}

  private static Session signInThroughLoginForm(String username) throws Exception {
    Pending pending = authorizeThroughLoginForm(username, "approve");
    Res callback = followCallback(pending);
    assertEquals(302, callback.status(), callback.body());
    return new Session(callback.requireCookie(bff.cookieName()), pending.idpSession());
  }

  /** Completes an authorize URL that already has an IDP session, through consent. */
  private static String approveConsentToSession(
      String authorizePath, String idpSession, String loginState) throws Exception {
    String cookie = IdpSessions.COOKIE + "=" + idpSession;
    Res page = get(authorizePath, cookie);
    assertEquals(200, page.status(), page.body());
    Res decided =
        post(
            "/consent",
            cookie,
            "decision",
            "approve",
            "authorize_query",
            authorizeQuery(page.body()));
    String consentId = decided.requireCookie(Consents.COOKIE);
    Res authorize =
        get(toPath(decided.location()), cookie + "; " + Consents.COOKIE + "=" + consentId);
    assertEquals(302, authorize.status(), authorize.body());
    Res callback = get(toPath(authorize.location()), bff.loginStateCookieName() + "=" + loginState);
    assertEquals(302, callback.status(), callback.body());
    return callback.requireCookie(bff.cookieName());
  }

  private static String basic() {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(
                (DemoClient.ID + ":" + OwnAuthApp.CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
  }

  private static Res tokenEndpoint(String path, String... fields) throws Exception {
    return send("POST", path, null, form(fields), "Authorization", basic());
  }

  private static String jsonString(String json, String name) {
    String marker = "\"" + name + "\":\"";
    int start = json.indexOf(marker);
    assertTrue(start >= 0, name + " missing from " + json);
    start += marker.length();
    return json.substring(start, json.indexOf('"', start));
  }

  private static String unique(String prefix) {
    return prefix + "-" + Crypto.randomToken(8).substring(0, 8).toLowerCase(Locale.ROOT);
  }

  private static String[] deviceCodes(String scope) throws Exception {
    Res res = tokenEndpoint("/oauth2/device_authorization", "scope", scope);
    assertEquals(200, res.status(), res.body());
    return new String[] {
      jsonString(res.body(), "device_code"), jsonString(res.body(), "user_code")
    };
  }

  private static Res poll(String deviceCode) throws Exception {
    return tokenEndpoint(
        "/oauth2/token",
        "grant_type",
        "urn:ietf:params:oauth:grant-type:device_code",
        "device_code",
        deviceCode);
  }

  /** A device code that {@code username} approved, not yet exchanged. */
  private static String approvedDeviceCode(String username) throws Exception {
    String[] codes = deviceCodes("read write");
    String cookie =
        IdpSessions.COOKIE + "=" + signIn(username, "/").requireCookie(IdpSessions.COOKIE);
    Res approve = post("/device", cookie, "user_code", codes[1], "decision", "approve");
    assertTrue(approve.body().contains("Device approved"), approve.body());
    return codes[0];
  }

  private static void createAccount(String username, String email, String password)
      throws Exception {
    Res res =
        post(
            "/create-account",
            null,
            "username",
            username,
            "name",
            username,
            "email",
            email,
            "password",
            password,
            "return_to",
            "/");
    assertEquals(302, res.status(), res.body());
  }

  /** Requests a reset for {@code email} and answers the emailed link's token, or null. */
  private static @Nullable String resetTokenFor(String email) throws Exception {
    Mailbox mailbox = app.getBean(Mailbox.class);
    int before = mailbox.sent().size();
    assertEquals(200, post("/forgot-password", null, "email", email).status());
    for (Mailbox.SentLink link : mailbox.sent().subList(before, mailbox.sent().size())) {
      if (link.kind().equals("password-reset")) {
        assertTrue(link.url().contains("/reset-password?token="), link.url());
        return queryParam(link.url(), "token");
      }
    }
    return null;
  }

  private static void resetPasswordFor(String email, String password) throws Exception {
    String token = resetTokenFor(email);
    assertNotNull(token);
    Res res = post("/reset-password", null, "token", token, "password", password);
    assertEquals(200, res.status(), res.body());
  }

  /** A signed-in page with the tokens its BFF session holds. */
  record AppSession(String session, String idpSession, String accessToken, String refreshToken) {}

  private static AppSession appSession(String username) throws Exception {
    Session signedIn = signInThroughLoginForm(username);
    SessionData stored = app.getBean(MemorySessionStore.class).read(signedIn.session());
    assertNotNull(stored);
    Secret refresh = stored.tokens().refreshToken();
    assertNotNull(refresh);
    return new AppSession(
        signedIn.session(),
        signedIn.idpSession(),
        stored.tokens().accessToken().expose(),
        refresh.expose());
  }

  private static int refreshStatus(String refreshToken) throws Exception {
    return tokenEndpoint(
            "/oauth2/token", "grant_type", "refresh_token", "refresh_token", refreshToken)
        .status();
  }

  private static boolean isActive(String accessToken) throws Exception {
    Res res = tokenEndpoint("/oauth2/introspect", "token", accessToken);
    assertEquals(200, res.status(), res.body());
    return res.body().contains("\"active\":true");
  }

  private static boolean reportsSignedIn(String session) throws Exception {
    return api("/auth/session", session).body().contains("\"isAuthenticated\":true");
  }

  private static int apiMeStatus(String session) throws Exception {
    return api("/api/me", session).status();
  }

  private static boolean idpSessionIsLive(String idpSession) throws Exception {
    return get("/device", IdpSessions.COOKIE + "=" + idpSession).status() == 200;
  }

  private static void expectSignedOut(AppSession session) throws Exception {
    assertFalse(reportsSignedIn(session.session()));
    assertEquals(401, apiMeStatus(session.session()));
    assertEquals(400, refreshStatus(session.refreshToken()));
    assertFalse(isActive(session.accessToken()));
  }

  @Nested
  class MachineClients {
    @Test
    void noMachineClientGetsAdmin() throws Exception {
      Res narrowed =
          tokenEndpoint("/oauth2/token", "grant_type", "client_credentials", "scope", "read admin");
      assertEquals(200, narrowed.status());
      assertEquals("read", jsonString(narrowed.body(), "scope"));
      Res refused =
          tokenEndpoint("/oauth2/token", "grant_type", "client_credentials", "scope", "admin");
      assertEquals(400, refused.status());
      assertEquals("invalid_scope", jsonString(refused.body(), "error"));
    }
  }

  @Nested
  class Pages {
    @Test
    void theHomePageListsTheSeededUsersAndLinksToCreateAccount() throws Exception {
      Res home = get("/", null);
      assertEquals(200, home.status());
      assertTrue(home.body().contains("App with own auth"));
      assertTrue(home.body().contains("<code>admin</code>"));
      assertTrue(home.body().contains("href=\"/create-account\""));
    }

    @Test
    void theLoginFormLinksToCreateAccountWithReturnToAndForgotPassword() throws Exception {
      Res page = get("/login?return_to=" + encode("/oauth2/authorize?x=1"), null);
      assertEquals(200, page.status());
      assertTrue(
          page.body().contains("/create-account?return_to=%2Foauth2%2Fauthorize%3Fx%3D1"),
          page.body());
      assertTrue(page.body().contains("href=\"/forgot-password\""));
    }

    @Test
    void theLoginFormEscapesTheReturnToItEchoes() throws Exception {
      Res page = get("/login?return_to=" + encode("/\"><script>x</script>"), null);
      assertFalse(page.body().contains("<script>x</script>"), page.body());
      assertTrue(page.body().contains("&quot;&gt;&lt;script&gt;"), page.body());
    }

    @Test
    void metadataAtTheIssuerAdvertisesTheEndpointsBelowOauth2() throws Exception {
      Res metadata = get("/.well-known/oauth-authorization-server", null);
      assertEquals(200, metadata.status(), metadata.body());
      assertEquals(base, jsonString(metadata.body(), "issuer"));
      assertEquals(base + "/oauth2/token", jsonString(metadata.body(), "token_endpoint"));
    }
  }

  @Nested
  class SignedOut {
    @Test
    void theSessionProbeAnswersUnauthenticatedWithoutACookie() throws Exception {
      Res session = send("GET", "/auth/session", null, null, "x-csrf", "1");
      assertEquals(200, session.status());
      assertTrue(session.body().contains("\"isAuthenticated\":false"), session.body());
    }

    @Test
    void theApiAnswers401WithoutASession() throws Exception {
      for (String path : List.of("/api/me", "/api/admin")) {
        Res res = get(path, null);
        assertEquals(401, res.status(), path);
        assertNotNull(res.headers().get("www-authenticate"), path);
      }
    }

    @Test
    void authorizeRedirectsToLoginWithoutAnIdpSession() throws Exception {
      Res login = postEmpty("/auth/login", null);
      Res authorize = get(toPath(login.location()), null);
      assertEquals(302, authorize.status());
      String location = authorize.location();
      assertTrue(location.startsWith("/login?return_to="), location);
      String returnTo = queryParam(location, "return_to");
      assertNotNull(returnTo);
      assertTrue(returnTo.startsWith("/oauth2/authorize?"), returnTo);
    }
  }

  @Nested
  class Login {
    @Test
    void badCredentialsAnswer401AndRenderTheFormAgain() throws Exception {
      Res res = post("/login", null, "username", "admin", "password", "nope", "return_to", "/");
      assertEquals(401, res.status());
      assertTrue(res.body().contains("Invalid username or password."));
      assertNull(res.cookie(IdpSessions.COOKIE));
    }

    @Test
    void anOffSiteReturnToFallsBackToTheHomePage() throws Exception {
      Res res = signIn("user", "https://evil.example/");
      assertEquals(302, res.status());
      assertEquals("/", res.location());
    }

    @Test
    void endToEndSignInCallsTheApiAndSignsOutOfBothSessions() throws Exception {
      Session session = signInThroughLoginForm("user");
      Res me = api("/api/me", session.session());
      assertEquals(200, me.status(), me.body());
      assertEquals("user-1", jsonString(me.body(), "sub"));
      assertEquals("read write", jsonString(me.body(), "scope"));
      assertEquals(200, api("/api/write", session.session()).status());
      Res admin = api("/api/admin", session.session());
      assertEquals(403, admin.status());
      assertTrue(admin.headers().get("www-authenticate").get(0).contains("insufficient_scope"));

      Res probe =
          send(
              "GET",
              "/auth/session",
              bff.cookieName() + "=" + session.session(),
              null,
              "x-csrf",
              "1");
      assertTrue(probe.body().contains("\"isAuthenticated\":true"), probe.body());
      assertTrue(probe.body().contains("\"username\":\"user\""), probe.body());

      Res logout =
          send(
              "POST",
              "/auth/logout",
              bff.cookieName() + "=" + session.session(),
              null,
              "x-csrf",
              "1");
      assertTrue(logout.status() < 400, "logout answered " + logout.status());
      assertEquals(401, api("/api/me", session.session()).status());

      Res idpLogout = postEmpty("/logout", IdpSessions.COOKIE + "=" + session.idpSession());
      assertEquals(204, idpLogout.status());
      assertFalse(idp.isLive(session.idpSession()));
    }

    @Test
    void logoutHonorsASameOriginReturnToElseAnswers204() throws Exception {
      Res back = post("/logout", null, "return_to", "/somewhere");
      assertEquals(302, back.status());
      assertEquals("/somewhere", back.location());
      assertEquals("", back.cookie(IdpSessions.COOKIE));
      assertEquals(204, post("/logout", null, "return_to", "https://evil.example/").status());
      assertEquals(204, postEmpty("/logout", null).status());
    }

    @Test
    void theAdminUserGetsTheAdminScope() throws Exception {
      Session session = signInThroughLoginForm("admin");
      assertEquals(200, api("/api/admin", session.session()).status());
    }
  }

  @Nested
  class Consent {
    private Res consentPage() throws Exception {
      Res login = postEmpty("/auth/login", null);
      String authorizePath = toPath(login.location());
      String idpSession = signIn("user", authorizePath).requireCookie(IdpSessions.COOKIE);
      return get(authorizePath, IdpSessions.COOKIE + "=" + idpSession);
    }

    @Test
    void thePageNarrowsTheDisplayedScopeToWhatTheUserCanGrant() throws Exception {
      Res page = consentPage();
      assertEquals(200, page.status());
      assertTrue(page.body().contains("<code>read</code>"), page.body());
      assertTrue(page.body().contains("<code>write</code>"), page.body());
      assertFalse(page.body().contains("<code>admin</code>"), page.body());
    }

    @Test
    void denyingConsentRedirectsTheClientWithAccessDenied() throws Exception {
      Pending pending = authorizeThroughLoginForm("user", "deny");
      assertEquals("access_denied", queryParam(pending.callbackPath(), "error"));
      assertNull(queryParam(pending.callbackPath(), "code"));
    }

    @Test
    void aForgedConsentOnTheAuthorizeUrlCannotSkipThePrompt() throws Exception {
      Res login = postEmpty("/auth/login", null);
      String authorizePath = toPath(login.location()) + "&consent=approve";
      String idpSession = signIn("user", authorizePath).requireCookie(IdpSessions.COOKIE);
      Res page = get(authorizePath, IdpSessions.COOKIE + "=" + idpSession);
      assertEquals(200, page.status());
      assertTrue(page.body().contains("is requesting access to"), page.body());
    }

    @Test
    void postingConsentWithoutAnIdpSessionIsRefused() throws Exception {
      Res res = post("/consent", null, "decision", "approve", "authorize_query", "?client_id=spa");
      assertEquals(403, res.status());
      assertNull(res.cookie(Consents.COOKIE));
    }

    /** A recorded approval, its IDP session and the authorize path it was for. */
    private String[] recordedConsent() throws Exception {
      Res login = postEmpty("/auth/login", null);
      String authorizePath = toPath(login.location());
      String idpSession = signIn("user", authorizePath).requireCookie(IdpSessions.COOKIE);
      Res page = get(authorizePath, IdpSessions.COOKIE + "=" + idpSession);
      Res decided =
          post(
              "/consent",
              IdpSessions.COOKIE + "=" + idpSession,
              "decision",
              "approve",
              "authorize_query",
              authorizeQuery(page.body()));
      return new String[] {authorizePath, idpSession, decided.requireCookie(Consents.COOKIE)};
    }

    private static void showsTheConsentPage(Res res) {
      assertEquals(200, res.status(), res.body());
      assertTrue(res.body().contains("is requesting access to"), res.body());
    }

    @Test
    void aDecisionIsTakenOnce() throws Exception {
      String[] recorded = recordedConsent();
      String cookie =
          IdpSessions.COOKIE + "=" + recorded[1] + "; " + Consents.COOKIE + "=" + recorded[2];
      assertEquals(302, get(recorded[0], cookie).status());
      showsTheConsentPage(get(recorded[0], cookie));
    }

    @Test
    void aDecisionDoesNotApplyToAnotherUser() throws Exception {
      String[] recorded = recordedConsent();
      String other = signIn("admin", "/").requireCookie(IdpSessions.COOKIE);
      showsTheConsentPage(
          get(
              recorded[0],
              IdpSessions.COOKIE + "=" + other + "; " + Consents.COOKIE + "=" + recorded[2]));
    }

    @Test
    void aDecisionDoesNotApplyToAnotherScope() throws Exception {
      String[] recorded = recordedConsent();
      String scope = queryParam(recorded[0], "scope");
      assertNotNull(scope);
      String narrower = recorded[0].replace("scope=" + encode(scope), "scope=read");
      assertFalse(narrower.equals(recorded[0]), recorded[0]);
      showsTheConsentPage(
          get(
              narrower,
              IdpSessions.COOKIE + "=" + recorded[1] + "; " + Consents.COOKIE + "=" + recorded[2]));
    }
  }

  @Nested
  class Device {

    @Test
    void theEntryPageNeedsASignIn() throws Exception {
      Res res = get("/device?user_code=ABCD", null);
      assertEquals(302, res.status());
      assertEquals("/login?return_to=" + encode("/device?user_code=ABCD"), res.location());
      String idpSession = signIn("user", "/").requireCookie(IdpSessions.COOKIE);
      Res page = get("/device", IdpSessions.COOKIE + "=" + idpSession);
      assertEquals(200, page.status());
      assertTrue(page.body().contains("Enter the code shown on your device."));
    }

    @Test
    void requestEnterCodeApproveIssuesAToken() throws Exception {
      String[] codes = deviceCodes("read write");
      String cookie =
          IdpSessions.COOKIE + "=" + signIn("admin", "/").requireCookie(IdpSessions.COOKIE);
      Res page = post("/device", cookie, "user_code", codes[1]);
      assertEquals(200, page.status());
      assertTrue(page.body().contains("Authorize <em>spa</em>"), page.body());

      Res approve = post("/device", cookie, "user_code", codes[1], "decision", "approve");
      assertEquals(200, approve.status());
      assertTrue(approve.body().contains("Device approved"), approve.body());

      Res token = poll(codes[0]);
      assertEquals(200, token.status(), token.body());
      assertEquals("read write", jsonString(token.body(), "scope"));
    }

    @Test
    void approvalNarrowsTheScopeToWhatTheUserCanGrant() throws Exception {
      String[] codes = deviceCodes("read write admin");
      String cookie =
          IdpSessions.COOKIE + "=" + signIn("user", "/").requireCookie(IdpSessions.COOKIE);
      Res approve = post("/device", cookie, "user_code", codes[1], "decision", "approve");
      assertTrue(approve.body().contains("Device approved"), approve.body());
      Res token = poll(codes[0]);
      assertEquals(200, token.status(), token.body());
      assertEquals("read write", jsonString(token.body(), "scope"));
    }

    @Test
    void postingWithoutAnIdpSessionRedirectsToLoginAndApprovesNothing() throws Exception {
      String[] codes = deviceCodes("read");
      Res res = post("/device", null, "user_code", codes[1], "decision", "approve");
      assertEquals(302, res.status());
      assertTrue(res.location().startsWith("/login?return_to="), res.location());
      Res token = poll(codes[0]);
      assertEquals(400, token.status());
      assertTrue(token.body().contains("authorization_pending"), token.body());
    }

    @Test
    void anUnknownCodeIsRefused() throws Exception {
      String cookie =
          IdpSessions.COOKIE + "=" + signIn("user", "/").requireCookie(IdpSessions.COOKIE);
      Res res = post("/device", cookie, "user_code", "NOPE-NOPE", "decision", "approve");
      assertEquals(400, res.status());
      assertTrue(res.body().contains("Unknown code."));
    }
  }

  @Nested
  class PromptAndMaxAge {
    /** A BFF sign-in's authorize path with {@code params} added, and its login state. */
    private String[] startLoginWith(String name, String value) throws Exception {
      Res login = postEmpty("/auth/login", null);
      String path = toPath(login.location()) + "&" + name + "=" + encode(value);
      return new String[] {path, login.requireCookie(bff.loginStateCookieName())};
    }

    private String signInAgainFor(String authorizePath) throws Exception {
      Res submit = signIn("user", authorizePath);
      assertEquals(302, submit.status());
      assertEquals(authorizePath, toPath(submit.location()));
      return submit.requireCookie(IdpSessions.COOKIE);
    }

    private void expectLoginRedirectFor(Res res, String authorizePath) {
      assertEquals(302, res.status(), res.body());
      String location = res.location();
      assertTrue(location.startsWith("/login?"), location);
      assertEquals(authorizePath, queryParam(location, "return_to"));
    }

    @Test
    void promptLoginSendsASignedInUserToSignInAgainThenIssuesACode() throws Exception {
      Session earlier = signInThroughLoginForm("user");
      String[] started = startLoginWith("prompt", "login");
      expectLoginRedirectFor(
          get(started[0], IdpSessions.COOKIE + "=" + earlier.idpSession()), started[0]);
      String fresh = signInAgainFor(started[0]);
      String session = approveConsentToSession(started[0], fresh, started[1]);
      assertEquals(200, api("/api/me", session).status());
    }

    @Test
    void promptLoginDoesNotCountASignInOlderThanTenMinutes() throws Exception {
      String[] started = startLoginWith("prompt", "login");
      String fresh = signInAgainFor(started[0]);
      idp.setAuthTime(fresh, Instant.now().minusSeconds(11 * 60));
      expectLoginRedirectFor(get(started[0], IdpSessions.COOKIE + "=" + fresh), started[0]);
    }

    @Test
    void promptLoginDoesNotCountASignInMadeForAnotherAuthorizeRequest() throws Exception {
      String[] first = startLoginWith("prompt", "login");
      String fresh = signInAgainFor(first[0]);
      String[] second = startLoginWith("prompt", "login");
      expectLoginRedirectFor(get(second[0], IdpSessions.COOKIE + "=" + fresh), second[0]);
    }

    @Test
    void maxAgeSendsAnOlderSignInToSignInAgain() throws Exception {
      Session earlier = signInThroughLoginForm("user");
      idp.setAuthTime(earlier.idpSession(), Instant.now().minusSeconds(600));
      String[] started = startLoginWith("max_age", "300");
      expectLoginRedirectFor(
          get(started[0], IdpSessions.COOKIE + "=" + earlier.idpSession()), started[0]);
    }

    @Test
    void maxAgeIssuesACodeForARecentSignIn() throws Exception {
      Session earlier = signInThroughLoginForm("user");
      String[] started = startLoginWith("max_age", "300");
      String session = approveConsentToSession(started[0], earlier.idpSession(), started[1]);
      assertFalse(session.isEmpty());
    }
  }

  @Nested
  class CreateAccount {
    @Test
    void theFormRenders() throws Exception {
      Res page = get("/create-account", null);
      assertEquals(200, page.status());
      assertTrue(page.body().contains("Create your account"));
    }

    @Test
    void fromScratchItStartsAFreshLoginAndLandsAuthenticated() throws Exception {
      String username = unique("new");
      Res created =
          post(
              "/create-account",
              null,
              "username",
              username,
              "name",
              "New Person",
              "password",
              "long enough password");
      assertEquals(302, created.status(), created.body());
      String continuation = created.location();
      assertTrue(continuation.startsWith("/auth/login"), continuation);
      String idpSession = created.requireCookie(IdpSessions.COOKIE);

      Res login = get(continuation, null);
      assertEquals(302, login.status(), login.body());
      String session =
          approveConsentToSession(
              toPath(login.location()),
              idpSession,
              login.requireCookie(bff.loginStateCookieName()));
      Res me = api("/api/me", session);
      assertEquals(200, me.status(), me.body());
      assertTrue(jsonString(me.body(), "sub").startsWith("user-"), me.body());
    }

    @Test
    void midAuthorizeItResumesTheInFlightAuthorizeUrl() throws Exception {
      Res login = postEmpty("/auth/login", null);
      String authorizePath = toPath(login.location());
      Res created =
          post(
              "/create-account",
              null,
              "username",
              unique("mid"),
              "password",
              "long enough password",
              "return_to",
              authorizePath);
      assertEquals(302, created.status(), created.body());
      assertEquals(authorizePath, created.location());
    }

    @Test
    void aDuplicateUsernameIsRefused() throws Exception {
      Res res =
          post("/create-account", null, "username", "user", "password", "long enough password");
      assertEquals(409, res.status());
      assertTrue(res.body().contains("That username is taken."));
    }

    @Test
    void aTooShortPasswordIsRefused() throws Exception {
      Res res = post("/create-account", null, "username", unique("short"), "password", "short");
      assertEquals(422, res.status());
      assertTrue(res.body().contains("at least 8 characters"), res.body());
    }

    @Test
    void anOffSiteReturnToIsNotFollowed() throws Exception {
      Res res =
          post(
              "/create-account",
              null,
              "username",
              unique("offsite"),
              "password",
              "long enough password",
              "return_to",
              "https://evil.example/");
      assertEquals(302, res.status());
      assertFalse(res.location().contains("evil.example"), res.location());
    }
  }

  @Nested
  class PasswordReset {
    @Test
    void theRequestFormRenders() throws Exception {
      Res res = get("/forgot-password", null);
      assertEquals(200, res.status());
      assertTrue(res.body().contains("Reset your password"));
      assertTrue(res.body().contains("name=\"email\""));
    }

    @Test
    void theRequestAnswersTheSameForKnownAndUnknownAddresses() throws Exception {
      Res known = post("/forgot-password", null, "email", "admin@example.com");
      Res unknown = post("/forgot-password", null, "email", "nobody@example.com");
      assertEquals(200, known.status());
      assertEquals(200, unknown.status());
      assertEquals(known.body(), unknown.body());
      assertTrue(known.body().contains("If an account exists"));
    }

    @Test
    void resetsAPasswordEndToEndWithASingleUseEmailedLink() throws Exception {
      String username = unique("reset");
      String email = username + "@example.com";
      createAccount(username, email, "original-password-1");

      String token = resetTokenFor(email);
      assertNotNull(token);
      assertEquals(200, get("/reset-password?token=" + encode(token), null).status());

      Res reset = post("/reset-password", null, "token", token, "password", "new-password-12");
      assertEquals(200, reset.status(), reset.body());
      assertTrue(reset.body().contains("Password reset"));

      Res old =
          post(
              "/login",
              null,
              "username",
              username,
              "password",
              "original-password-1",
              "return_to",
              "/");
      assertEquals(401, old.status());
      Res fresh =
          post(
              "/login",
              null,
              "username",
              username,
              "password",
              "new-password-12",
              "return_to",
              "/");
      assertEquals(302, fresh.status());

      Res reuse = post("/reset-password", null, "token", token, "password", "again-password-1");
      assertEquals(400, reuse.status());
    }

    @Test
    void endsEveryAppSessionAndTokenTheAccountHeldBeforeTheReset() throws Exception {
      String username = unique("ends");
      String email = username + "@example.com";
      createAccount(username, email, "password");
      AppSession first = appSession(username);
      AppSession second = appSession(username);
      assertEquals(200, apiMeStatus(second.session()));

      resetPasswordFor(email, "new-password-12");

      for (AppSession session : List.of(first, second)) {
        expectSignedOut(session);
        assertFalse(idpSessionIsLive(session.idpSession()));
      }
    }

    @Test
    void leavesAnotherAccountsAppSessionAndTokensAlone() throws Exception {
      String username = unique("owner");
      String email = username + "@example.com";
      createAccount(username, email, "original-password-1");
      String bystanderName = unique("bystander");
      createAccount(bystanderName, bystanderName + "@example.com", "password");
      AppSession bystander = appSession(bystanderName);

      resetPasswordFor(email, "new-password-12");

      assertTrue(reportsSignedIn(bystander.session()));
      assertEquals(200, apiMeStatus(bystander.session()));
      assertTrue(isActive(bystander.accessToken()));
      assertTrue(idpSessionIsLive(bystander.idpSession()));
      assertEquals(200, refreshStatus(bystander.refreshToken()));
    }

    @Test
    void signsOutWhoeverRegisteredTheAddressOnceItsOwnerResetsThePassword() throws Exception {
      String username = unique("squatter");
      String email = unique("owner") + "@example.com";
      createAccount(username, email, "password");
      AppSession squatter = appSession(username);

      resetPasswordFor(email, "owners-own-secret");

      expectSignedOut(squatter);
    }

    @Test
    void refusesAnAuthorizationCodeMintedBeforeTheReset() throws Exception {
      String username = unique("pending");
      String email = username + "@example.com";
      createAccount(username, email, "password");
      Pending pending = authorizeThroughLoginForm(username, "approve");

      resetPasswordFor(email, "new-password-12");

      assertNull(followCallback(pending).cookie(bff.cookieName()));
    }

    @Test
    void refusesADeviceApprovedBeforeTheReset() throws Exception {
      String username = unique("device");
      String email = username + "@example.com";
      createAccount(username, email, "password");
      String deviceCode = approvedDeviceCode(username);

      resetPasswordFor(email, "new-password-12");

      Res res = poll(deviceCode);
      assertEquals(400, res.status());
      assertFalse(res.body().contains("access_token"), res.body());
    }

    @Test
    void revokeOthersKeepsTheNamedIdpSessionAndEndsEveryOtherSessionAndToken() throws Exception {
      String username = unique("others");
      createAccount(username, "", "password");
      AppSession current = appSession(username);
      AppSession other = appSession(username);
      DemoUser user = app.getBean(DemoUsers.class).findByUsername(username);
      assertNotNull(user);

      app.getBean(AppSessions.class).revokeOthers(user.id(), current.idpSession());

      assertTrue(idpSessionIsLive(current.idpSession()));
      assertFalse(idpSessionIsLive(other.idpSession()));
      expectSignedOut(current);
      expectSignedOut(other);

      Res start = get("/auth/login?return_to=/", null);
      assertEquals(302, start.status(), start.body());
      String resumed =
          approveConsentToSession(
              toPath(start.location()),
              current.idpSession(),
              start.requireCookie(bff.loginStateCookieName()));
      assertEquals(200, apiMeStatus(resumed));
    }

    @Test
    void revokeOthersRefusesADeviceAnotherSessionApproved() throws Exception {
      String username = unique("others-device");
      createAccount(username, "", "password");
      String deviceCode = approvedDeviceCode(username);
      String current = signIn(username, "/").requireCookie(IdpSessions.COOKIE);
      DemoUser user = app.getBean(DemoUsers.class).findByUsername(username);
      assertNotNull(user);

      app.getBean(AppSessions.class).revokeOthers(user.id(), current);

      Res res = poll(deviceCode);
      assertEquals(400, res.status());
      assertFalse(res.body().contains("access_token"), res.body());
    }

    @Test
    void rejectsATooShortNewPasswordWithoutBurningTheToken() throws Exception {
      String username = unique("weak");
      String email = username + "@example.com";
      createAccount(username, email, "original-password-1");
      String token = resetTokenFor(email);
      assertNotNull(token);

      Res weak = post("/reset-password", null, "token", token, "password", "short");
      assertEquals(422, weak.status());
      assertTrue(weak.body().contains("at least 8 characters"), weak.body());

      Res retry = post("/reset-password", null, "token", token, "password", "long-enough-12");
      assertEquals(200, retry.status(), retry.body());
    }

    @Test
    void matchesResetEmailsCaseInsensitively() throws Exception {
      assertNotNull(resetTokenFor("ADMIN@Example.com"));
    }

    @Test
    void rejectsAnInvalidResetLink() throws Exception {
      assertEquals(400, get("/reset-password?token=garbage", null).status());
    }
  }

  @Nested
  class EmailVerification {
    @Test
    void verifiesANewAccountsEmailWithASingleUseLink() throws Exception {
      Mailbox mailbox = app.getBean(Mailbox.class);
      DemoUsers users = app.getBean(DemoUsers.class);
      int before = mailbox.sent().size();
      String username = unique("verify");
      String email = username + "@example.com";
      Res created =
          post(
              "/create-account",
              null,
              "username",
              username,
              "name",
              username,
              "email",
              email,
              "password",
              "signup-password-1",
              "return_to",
              "/");
      assertEquals(302, created.status(), created.body());
      Mailbox.SentLink link = null;
      for (Mailbox.SentLink sent : mailbox.sent().subList(before, mailbox.sent().size())) {
        if (sent.kind().equals("email-verification") && sent.to().equals(email)) {
          link = sent;
        }
      }
      assertNotNull(link);
      assertTrue(link.url().contains("/verify-email?token="), link.url());
      String cookie = IdpSessions.COOKIE + "=" + created.requireCookie(IdpSessions.COOKIE);
      DemoUser user = users.findByUsername(username);
      assertNotNull(user);
      assertFalse(users.isEmailVerified(user.id()));

      String token = queryParam(link.url(), "token");
      assertNotNull(token);
      String path = "/verify-email?token=" + encode(token);
      Res signedOut = get(path, null);
      assertEquals(401, signedOut.status());
      assertTrue(signedOut.body().contains("Sign in to verify your email"));
      assertFalse(users.isEmailVerified(user.id()));

      Res verify = get(path, cookie);
      assertEquals(200, verify.status(), verify.body());
      assertTrue(verify.body().contains("Email verified"));
      assertTrue(users.isEmailVerified(user.id()));

      assertEquals(400, get(path, cookie).status());
    }

    @Test
    void anotherAccountsSessionCannotSpendTheLink() throws Exception {
      Mailbox mailbox = app.getBean(Mailbox.class);
      int before = mailbox.sent().size();
      String username = unique("mine");
      createAccount(username, username + "@example.com", "password");
      Mailbox.SentLink link = mailbox.sent().get(mailbox.sent().size() - 1);
      assertTrue(mailbox.sent().size() > before);
      String token = queryParam(link.url(), "token");
      assertNotNull(token);
      String path = "/verify-email?token=" + encode(token);
      String other =
          IdpSessions.COOKIE + "=" + signIn("user", "/").requireCookie(IdpSessions.COOKIE);

      Res wrong = get(path, other);
      assertEquals(403, wrong.status());
      assertTrue(wrong.body().contains("/login?return_to="), wrong.body());

      String mine =
          IdpSessions.COOKIE + "=" + signIn(username, "/").requireCookie(IdpSessions.COOKIE);
      assertEquals(200, get(path, mine).status());
    }

    @Test
    void rejectsAMissingOrGarbageToken() throws Exception {
      assertEquals(400, get("/verify-email", null).status());
      assertEquals(400, get("/verify-email?token=garbage", null).status());
    }
  }
}
