package com.udibo.oauth2.bff;

import static com.udibo.oauth2.Fixtures.privateKey;
import static com.udibo.oauth2.Fixtures.publicKey;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.DpopKey;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.MemoryDpopReplayStore;
import com.udibo.oauth2.MovingClock;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SessionState;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** The BFF's routes against a fake authorization server, driven by a fake browser. */
class BffTest {
  private static final String ISSUER = "https://as.example";
  private static final String ORIGIN = "https://app.example";
  private static final String REDIRECT = ORIGIN + "/auth/callback";
  private static final long NOW = 1767225600L;

  /** The authorization server: discovery, keys, and a scripted token endpoint. */
  private static final class Server implements HttpTransport {
    final Map<String, String> metadata = new LinkedHashMap<>();
    final Deque<HttpResponse> tokens = new ArrayDeque<>();
    final List<HttpRequest> received = new ArrayList<>();
    volatile CountDownLatch tokenGate;

    Server() {
      metadata.put("issuer", ISSUER);
      metadata.put("authorization_endpoint", ISSUER + "/authorize");
      metadata.put("token_endpoint", ISSUER + "/token");
      metadata.put("revocation_endpoint", ISSUER + "/revoke");
      metadata.put("jwks_uri", ISSUER + "/jwks");
    }

    void token(int status, String body) {
      tokens.add(HttpResponse.of(status, HttpHeaders.of("content-type", "application/json"), body));
    }

    List<String> forms(String path) {
      List<String> forms = new ArrayList<>();
      synchronized (received) {
        for (HttpRequest request : received) {
          if (request.uri().toString().equals(ISSUER + path)) {
            forms.add(new String(request.body(), StandardCharsets.UTF_8));
          }
        }
      }
      return forms;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      synchronized (received) {
        received.add(request);
      }
      String url = request.uri().toString();
      HttpHeaders json = HttpHeaders.of("content-type", "application/json");
      if (url.equals(ISSUER + "/.well-known/oauth-authorization-server")) {
        return HttpResponse.of(200, json, Json.write(metadata));
      }
      if (url.equals(ISSUER + "/jwks")) {
        return HttpResponse.of(
            200, json, Json.write(Map.of("keys", List.of(publicKey("es256-a")))));
      }
      if (url.equals(ISSUER + "/revoke")) {
        return HttpResponse.of(200, HttpHeaders.EMPTY, "");
      }
      if (url.equals(ISSUER + "/token")) {
        CountDownLatch gate = tokenGate;
        if (gate != null) {
          try {
            gate.await(5, TimeUnit.SECONDS);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        }
        synchronized (tokens) {
          HttpResponse next = tokens.poll();
          return next != null ? next : HttpResponse.of(500, json, "{\"error\":\"server_error\"}");
        }
      }
      return HttpResponse.of(404, HttpHeaders.EMPTY, "");
    }
  }

  /** A browser's cookie store, applying Set-Cookie by name. */
  private static final class Browser {
    final Map<String, String> cookies = new LinkedHashMap<>();
    final List<String> lastSetCookies = new ArrayList<>();

    HttpRequest request(String method, String path, String... headers) {
      HttpRequest.Builder builder = HttpRequest.builder(method, URI.create(ORIGIN + path));
      StringBuilder cookie = new StringBuilder();
      cookies.forEach(
          (k, v) -> cookie.append(cookie.isEmpty() ? "" : "; ").append(k).append('=').append(v));
      if (!cookie.isEmpty()) {
        builder.header("cookie", cookie.toString());
      }
      for (int i = 0; i < headers.length; i += 2) {
        builder.header(headers[i], headers[i + 1]);
      }
      return builder.build();
    }

    HttpResponse receive(HttpResponse response) {
      receive(response.headers().all("set-cookie"));
      return response;
    }

    void receive(List<String> setCookies) {
      lastSetCookies.clear();
      lastSetCookies.addAll(setCookies);
      for (String set : setCookies) {
        String pair = set.substring(0, set.indexOf(';'));
        int eq = pair.indexOf('=');
        if (set.contains("Max-Age=0")) {
          cookies.remove(pair.substring(0, eq));
        } else {
          cookies.put(pair.substring(0, eq), pair.substring(eq + 1));
        }
      }
    }
  }

  private final Server server = new Server();
  private final MovingClock clock = new MovingClock(Instant.ofEpochSecond(NOW));
  private final MemorySessionStore store = MemorySessionStore.builder().clock(clock).build();

  private String idToken(String sub, Consumer<Map<String, Object>> edit) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", ISSUER);
    claims.put("aud", "bff");
    claims.put("sub", sub);
    claims.put("sid", "sid-" + sub);
    claims.put("iat", clock.instant().getEpochSecond());
    claims.put("exp", clock.instant().getEpochSecond() + 3600);
    edit.accept(claims);
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", "ES256");
    header.put("kid", "es256-a");
    return Jws.sign(header, claims, Jwk.importPrivate(privateKey("es256-a")));
  }

  private String tokenResponse(String access, String refresh, String idToken) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("access_token", access);
    body.put("token_type", "Bearer");
    body.put("expires_in", 3600);
    if (refresh != null) {
      body.put("refresh_token", refresh);
    }
    if (idToken != null) {
      body.put("id_token", idToken);
    }
    return Json.write(body);
  }

  private AuthRequestStorageFactory pending() {
    return AuthRequestStorageFactory.of(
        com.udibo.oauth2.MemoryAuthRequestStorage.builder().clock(clock).build());
  }

  private DirectClient client() {
    return DirectClient.builder("bff")
        .issuer(ISSUER)
        .clientSecret(Secret.of("bff-secret"))
        .clock(clock)
        .transport(server)
        .build();
  }

  private Bff.Builder builder() {
    return Bff.builder(client(), REDIRECT, store, pending()).scope("openid profile").clock(clock);
  }

  private static Map<String, String> query(String url) {
    Map<String, String> values = new LinkedHashMap<>();
    for (Map.Entry<String, String> pair : Form.parse(URI.create(url).getRawQuery()).pairs()) {
      values.putIfAbsent(pair.getKey(), pair.getValue());
    }
    return values;
  }

  private static String location(HttpResponse response) {
    return response.headers().first("location").orElseThrow();
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> body(HttpResponse response) {
    return (Map<String, Object>) Json.parse(response.bodyText());
  }

  /** Signs {@code browser} in and answers the callback's response. */
  private HttpResponse signIn(Bff bff, Browser browser, String returnTo) throws Exception {
    HttpResponse login =
        browser.receive(
            bff.handleLogin(
                browser.request(
                    "GET",
                    "/auth/login"
                        + (returnTo == null ? "" : "?return_to=" + returnTo.replace("?", "%3F")))));
    String state = query(location(login)).get("state");
    return browser.receive(
        bff.handleCallback(
            browser.request("GET", "/auth/callback?code=c-1&state=" + state + "&iss=" + ISSUER)));
  }

  @Test
  void loginRedirectsToTheAuthorizationEndpointWithPkceAndAState() throws Exception {
    Bff bff = builder().extraParam("prompt", "login").build();
    Browser browser = new Browser();
    HttpResponse login =
        browser.receive(bff.handleLogin(browser.request("GET", "/auth/login?return_to=/x")));
    assertEquals(302, login.status());
    assertEquals("no-store", login.headers().first("cache-control").orElseThrow());
    Map<String, String> query = query(location(login));
    assertTrue(location(login).startsWith(ISSUER + "/authorize?"));
    assertEquals("code", query.get("response_type"));
    assertEquals("bff", query.get("client_id"));
    assertEquals(REDIRECT, query.get("redirect_uri"));
    assertEquals("S256", query.get("code_challenge_method"));
    assertEquals("openid profile", query.get("scope"));
    assertEquals("login", query.get("prompt"));
    assertNotNull(query.get("state"));
    assertTrue(browser.cookies.containsKey("__Host-oauth2_login_state"));
    assertTrue(browser.lastSetCookies.get(0).contains("SameSite=Lax"));
  }

  @Test
  void aResolvedOriginMovesSignInRefreshAndTheAcceptedIssuer() throws Exception {
    String preview = "https://preview.example";
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> c.put("iss", preview))));
    Bff bff = builder().resolveOrigin(request -> "HTTPS://Preview.Example/").build();
    Browser browser = new Browser();
    HttpResponse login = browser.receive(bff.handleLogin(browser.request("GET", "/auth/login")));
    assertTrue(location(login).startsWith(preview + "/authorize?"), location(login));
    assertEquals(preview + "/auth/callback", query(location(login)).get("redirect_uri"));
    String state = query(location(login)).get("state");
    HttpResponse callback =
        browser.receive(
            bff.handleCallback(
                browser.request(
                    "GET", "/auth/callback?code=c-1&state=" + state + "&iss=" + preview)));
    assertEquals(302, callback.status(), callback.bodyText());
    assertTrue(browser.cookies.containsKey("__Host-oauth2_session"));

    clock.advance(Duration.ofHours(2));
    server.token(200, tokenResponse("at-2", "rt-2", idToken("user-1", c -> c.put("iss", preview))));
    AttachToken attached = bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1"));
    AttachToken.Continue next = assertInstanceOf(AttachToken.Continue.class, attached);
    assertEquals("Bearer at-2", next.request().headers().first("authorization").orElseThrow());

    Bff plain = builder().build();
    Browser other = new Browser();
    HttpResponse start = other.receive(plain.handleLogin(other.request("GET", "/auth/login")));
    String otherState = query(location(start)).get("state");
    HttpResponse refused =
        other.receive(
            plain.handleCallback(
                other.request(
                    "GET", "/auth/callback?code=c-1&state=" + otherState + "&iss=" + preview)));
    assertEquals(400, refused.status());
    assertEquals("invalid_request", body(refused).get("error"));
  }

  @Test
  void aBffWithoutARedirectUriDerivesItFromTheRequest() throws Exception {
    Bff derived = Bff.builder(client(), store, pending()).clock(clock).build();
    Browser browser = new Browser();
    HttpResponse login =
        browser.receive(derived.handleLogin(browser.request("GET", "/auth/login")));
    assertEquals(REDIRECT, query(location(login)).get("redirect_uri"));
    Bff resolved =
        Bff.builder(client(), store, pending())
            .resolveOrigin(request -> "https://tenant.example")
            .clock(clock)
            .build();
    HttpResponse moved =
        browser.receive(resolved.handleLogin(browser.request("GET", "/auth/login")));
    assertEquals(
        "https://tenant.example/auth/callback", query(location(moved)).get("redirect_uri"));
    for (String bad :
        List.of("https://tenant.example/path", "https://u@tenant.example", "not a url", "x:y")) {
      Bff broken = builder().resolveOrigin(request -> bad).build();
      assertThrows(
          OAuth2Exception.class,
          () -> broken.handleLogin(browser.request("GET", "/auth/login")),
          bad);
    }
    Bff unresolved = builder().resolveOrigin(request -> null).build();
    HttpResponse own =
        browser.receive(unresolved.handleLogin(browser.request("GET", "/auth/login")));
    assertEquals(REDIRECT, query(location(own)).get("redirect_uri"));
  }

  @Test
  void aCallbackCreatesTheSessionAndTheProbeReportsIt() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    HttpResponse callback = signIn(bff, browser, "/after?x=1");
    assertEquals(302, callback.status(), callback.bodyText());
    assertEquals("/after?x=1", location(callback));
    assertTrue(browser.cookies.containsKey("__Host-oauth2_session"));
    assertFalse(browser.cookies.containsKey("__Host-oauth2_login_state"));
    String sessionCookie =
        browser.lastSetCookies.stream()
            .filter(c -> c.startsWith("__Host-oauth2_session="))
            .findFirst()
            .orElseThrow();
    assertTrue(sessionCookie.contains("HttpOnly"));
    assertTrue(sessionCookie.contains("Max-Age=1209600"));
    assertTrue(server.forms("/token").get(0).contains("code_verifier="));

    HttpResponse refused = bff.handleSession(browser.request("GET", "/auth/session"));
    assertEquals(403, refused.status());
    assertEquals("csrf_validation_failed", body(refused).get("error"));
    assertEquals(
        "Send the x-csrf header. See https://www.udibo.com/docs/oauth2/java/guides/add-sign-in",
        body(refused).get("error_description"));

    HttpResponse probe = bff.handleSession(browser.request("GET", "/auth/session", "x-csrf", "1"));
    assertEquals(200, probe.status());
    Map<String, Object> state = body(probe);
    assertEquals(true, state.get("isAuthenticated"));
    assertEquals("user-1", ((Map<?, ?>) state.get("user")).get("sub"));
    assertEquals(3600L, ((Number) state.get("sessionExpiresIn")).longValue());
    assertEquals("/auth/logout", state.get("logoutUrl"));

    SessionRead read = bff.readSession(browser.request("GET", "/page"));
    assertTrue(read.state().isAuthenticated());
    HttpResponse anonymous = bff.handleSession(new Browser().request("GET", "/auth/session"));
    assertEquals(false, body(anonymous).get("isAuthenticated"));
    assertEquals(
        SessionState.SIGNED_OUT, bff.readSession(new Browser().request("GET", "/")).state());
  }

  @Test
  void aCallbackFailureAnswersFixedText() throws Exception {
    Bff bff = builder().build();
    Browser browser = new Browser();
    HttpResponse login = browser.receive(bff.handleLogin(browser.request("GET", "/auth/login")));
    String state = query(location(login)).get("state");
    String[][] cases = {
      {"error=access_denied&error_description=call%20555&state=" + state, "access_denied"},
      {"error=call_555&state=" + state, "invalid_request"},
      {"code=c-1", "invalid_request"},
      {"code=c-1&state=other", "invalid_request"},
      {"code=c-1&state=" + state + "&iss=https%3A%2F%2Fevil.example", "invalid_request"},
    };
    for (String[] c : cases) {
      HttpResponse response = bff.handleCallback(browser.request("GET", "/auth/callback?" + c[0]));
      assertEquals(400, response.status(), c[0]);
      assertEquals(c[1], body(response).get("error"), c[0]);
      assertFalse(response.bodyText().contains("555"));
    }
    assertTrue(server.forms("/token").isEmpty());
    HttpResponse foreign =
        bff.handleCallback(new Browser().request("GET", "/auth/callback?code=c-1&state=" + state));
    assertEquals("invalid_request", body(foreign).get("error"));
  }

  @Test
  void anIdTokenThatFailsVerificationCreatesNoSession() throws Exception {
    List<Consumer<Map<String, Object>>> edits =
        List.of(
            c -> c.put("aud", "other"),
            c -> c.put("iss", "https://evil.example"),
            c -> c.put("exp", NOW - 10));
    for (Consumer<Map<String, Object>> edit : edits) {
      server.token(200, tokenResponse("at-1", null, idToken("user-1", edit)));
      Browser browser = new Browser();
      HttpResponse callback = signIn(builder().build(), browser, null);
      assertEquals(400, callback.status());
      assertEquals("invalid_grant", body(callback).get("error"));
      assertFalse(browser.cookies.containsKey("__Host-oauth2_session"));
    }
    server.token(400, "{\"error\":\"invalid_grant\"}");
    HttpResponse refused = signIn(builder().build(), new Browser(), null);
    assertEquals("invalid_grant", body(refused).get("error"));
  }

  @Test
  void theCallbackErrorHookAnswersFailures() throws Exception {
    Bff bff =
        builder()
            .onCallbackError((request, error) ->
                HttpResponse.of(418, HttpHeaders.EMPTY, error.error() + " " + error.cause()))
            .build();
    HttpResponse response =
        bff.handleCallback(new Browser().request("GET", "/auth/callback?error=access_denied"));
    assertEquals(418, response.status());
    assertEquals("access_denied null", response.bodyText());
    assertEquals("no-store", response.headers().first("cache-control").orElseThrow());
    Bff broken =
        builder()
            .onCallbackError((request, error) -> {
              throw new IllegalStateException("boom");
            })
            .build();
    assertThrows(
        OAuth2Exception.class,
        () -> broken.handleCallback(new Browser().request("GET", "/auth/callback")));
  }

  @Test
  void attachTokenAddsTheAccessTokenAndRefreshesItWhenDue() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);

    AttachToken anonymous = bff.attachToken(new Browser().request("GET", "/api/x"));
    assertNull(
        assertInstanceOf(AttachToken.Continue.class, anonymous)
            .request()
            .headers()
            .first("authorization")
            .orElse(null));
    AttachToken refused = bff.attachToken(browser.request("GET", "/api/x"));
    assertEquals(403, assertInstanceOf(AttachToken.Respond.class, refused).response().status());
    AttachToken own =
        bff.attachToken(browser.request("GET", "/api/x", "authorization", "Bearer mine"));
    assertEquals(
        "Bearer mine",
        assertInstanceOf(AttachToken.Continue.class, own)
            .request()
            .headers()
            .first("authorization")
            .orElseThrow());

    AttachToken.Continue attached =
        assertInstanceOf(
            AttachToken.Continue.class,
            bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    assertEquals("Bearer at-1", attached.request().headers().first("authorization").orElseThrow());

    clock.advance(Duration.ofSeconds(3590));
    server.token(200, tokenResponse("at-2", "rt-2", null));
    attached =
        assertInstanceOf(
            AttachToken.Continue.class,
            bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    assertEquals("Bearer at-2", attached.request().headers().first("authorization").orElseThrow());
    assertTrue(server.forms("/token").get(1).contains("refresh_token=rt-1"));
    browser.receive(attached.setCookies());
    SessionData data = store.read(browser.cookies.get("__Host-oauth2_session"));
    assertEquals("rt-2", data.refreshToken().expose());
    assertNotNull(data.tokens().idToken());
  }

  @Test
  void aRefusedRefreshEndsTheSessionAndAFailedOneAnswers502() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    clock.advance(Duration.ofHours(1));
    server.token(503, "{\"error\":\"temporarily_unavailable\"}");
    AttachToken.Respond unavailable =
        assertInstanceOf(
            AttachToken.Respond.class,
            bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    assertEquals(502, unavailable.response().status());
    assertEquals("temporarily_unavailable", body(unavailable.response()).get("error"));

    server.token(400, "{\"error\":\"invalid_grant\"}");
    AttachToken.Continue revoked =
        assertInstanceOf(
            AttachToken.Continue.class,
            bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    assertNull(revoked.request().headers().first("authorization").orElse(null));
    browser.receive(revoked.setCookies());
    assertFalse(browser.cookies.containsKey("__Host-oauth2_session"));
  }

  @Test
  void aRefreshedIdTokenForAnotherSubjectIsRefused() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    clock.advance(Duration.ofSeconds(3601));
    server.token(200, tokenResponse("at-2", "rt-2", idToken("user-2", c -> {})));
    AttachToken.Respond refused =
        assertInstanceOf(
            AttachToken.Respond.class,
            bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    assertEquals(502, refused.response().status());
  }

  @Test
  void aRefreshKeepsTheIssAndSubOfTheHeldIdTokenForASessionStoredWithoutThem() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    String cookie = browser.cookies.get("__Host-oauth2_session");
    SessionData signedIn = store.read(cookie);
    assertNotNull(signedIn);
    assertEquals("user-1", signedIn.sub());
    store.update(cookie, signedIn.withSub(null).withIss(null).withUser(Map.of()));
    clock.advance(Duration.ofSeconds(3601));
    server.token(200, tokenResponse("at-2", "rt-2", idToken("user-1", c -> {})));
    assertInstanceOf(
        AttachToken.Continue.class,
        bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1")));
    SessionData refreshed = store.read(cookie);
    assertNotNull(refreshed);
    assertEquals("user-1", refreshed.sub());
    assertEquals(signedIn.iss(), refreshed.iss());
    assertNotNull(refreshed.iss());
  }

  @Test
  void concurrentRequestsShareOneRefresh() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    clock.advance(Duration.ofHours(1));
    server.token(200, tokenResponse("at-2", "rt-2", null));
    server.tokenGate = new CountDownLatch(1);
    List<String> seen = java.util.Collections.synchronizedList(new ArrayList<>());
    List<Thread> threads = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      threads.add(
          Thread.ofVirtual()
              .start(() -> {
                try {
                  AttachToken.Continue attached =
                      (AttachToken.Continue)
                          bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1"));
                  seen.add(attached.request().headers().first("authorization").orElseThrow());
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                }
              }));
    }
    Thread.sleep(200);
    server.tokenGate.countDown();
    for (Thread thread : threads) {
      thread.join(5000);
    }
    assertEquals(List.of("Bearer at-2", "Bearer at-2", "Bearer at-2", "Bearer at-2"), seen);
    assertEquals(2, server.forms("/token").size());
  }

  @Test
  void aRotatedCookieLeadsToItsSuccessor() throws Exception {
    EncryptedCookieSessionStore cookies =
        EncryptedCookieSessionStore.builder(Secret.of("0123456789abcdef0123456789abcdef"))
            .clock(clock)
            .build();
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff =
        Bff.builder(client(), REDIRECT, cookies, pending()).scope("openid").clock(clock).build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Browser stale = new Browser();
    stale.cookies.putAll(browser.cookies);
    clock.advance(Duration.ofHours(1));
    server.token(200, tokenResponse("at-2", "rt-2", null));
    AttachToken.Continue first =
        (AttachToken.Continue) bff.attachToken(browser.request("GET", "/api/x", "x-csrf", "1"));
    assertEquals("Bearer at-2", first.request().headers().first("authorization").orElseThrow());
    AttachToken.Continue raced =
        (AttachToken.Continue) bff.attachToken(stale.request("GET", "/api/x", "x-csrf", "1"));
    assertEquals("Bearer at-2", raced.request().headers().first("authorization").orElseThrow());
    assertEquals(2, server.forms("/token").size());
  }

  @Test
  void logoutRevokesEndsTheSessionAndChecksTheOrigin() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    assertEquals(
        403,
        bff.handleLogout(browser.request("GET", "/auth/logout", "sec-fetch-site", "cross-site"))
            .status());
    assertEquals(
        403,
        bff.handleLogout(browser.request("GET", "/auth/logout", "origin", "https://evil.example"))
            .status());
    assertEquals(403, bff.handleLogout(browser.request("POST", "/auth/logout")).status());
    assertEquals(403, bff.handleLogout(browser.request("GET", "/auth/logout")).status());
    String cookie = browser.cookies.get("__Host-oauth2_session");
    HttpResponse out =
        browser.receive(
            bff.handleLogout(
                browser.request("GET", "/auth/logout?return_to=/bye", "referer", ORIGIN + "/x")));
    assertEquals(302, out.status());
    assertEquals("/bye", location(out));
    assertTrue(server.forms("/revoke").get(0).contains("token=rt-1"));
    assertNull(store.read(cookie));
    assertFalse(browser.cookies.containsKey("__Host-oauth2_session"));
    HttpResponse anonymous = bff.handleLogout(new Browser().request("POST", "/auth/logout"));
    assertEquals(303, anonymous.status());
    assertEquals("/", location(anonymous));
  }

  @Test
  void rpInitiatedLogoutRedirectsToTheEndSessionEndpoint() throws Exception {
    server.metadata.put("end_session_endpoint", ISSUER + "/logout?keep=1&client_id=x");
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    Bff bff = builder().rpInitiatedLogout(true).build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    HttpResponse out =
        bff.handleLogout(browser.request("POST", "/auth/logout?return_to=/bye", "x-csrf", "1"));
    assertEquals(303, out.status());
    Map<String, String> query = query(location(out));
    assertTrue(location(out).startsWith(ISSUER + "/logout?"));
    assertEquals("1", query.get("keep"));
    assertEquals("bff", query.get("client_id"));
    assertEquals(ORIGIN + "/bye", query.get("post_logout_redirect_uri"));
    assertNotNull(query.get("id_token_hint"));

    server.metadata.remove("end_session_endpoint");
    Bff local = builder().rpInitiatedLogout(true).build();
    HttpResponse plain = local.handleLogout(new Browser().request("GET", "/auth/logout"));
    assertEquals("/", location(plain));
  }

  @Test
  void theBackchannelReceiverEndsTheNamedSessions() throws Exception {
    assertEquals(
        "not_supported",
        body(builder()
                .build()
                .handleBackchannel(new Browser().request("POST", "/auth/backchannel")))
            .get("error"));
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    Bff bff =
        builder()
            .backchannelLogout(
                new BackchannelLogout(
                    token ->
                        switch (token) {
                          case "good" -> new LogoutCriteria(null, Secret.of("sid-user-1"));
                          case "empty" -> new LogoutCriteria("user-1", Secret.of(""));
                          default -> null;
                        },
                    64))
            .build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    String form = "application/x-www-form-urlencoded";
    assertEquals(
        "missing logout_token",
        body(bff.handleBackchannel(post("", form))).get("error_description"));
    assertEquals(
        "missing logout_token",
        body(bff.handleBackchannel(post("logout_token=good", "text/plain")))
            .get("error_description"));
    assertEquals(
        "invalid logout_token",
        body(bff.handleBackchannel(post("logout_token=bad", form))).get("error_description"));
    assertEquals(
        "invalid logout_token",
        body(bff.handleBackchannel(post("logout_token=empty", form))).get("error_description"));
    assertEquals(
        "request body is too large",
        body(bff.handleBackchannel(post("logout_token=" + "a".repeat(80), form)))
            .get("error_description"));
    HttpResponse declared =
        bff.handleBackchannel(
            HttpRequest.builder("POST", URI.create(ORIGIN + "/auth/backchannel"))
                .header("content-type", form)
                .header("content-length", "99999999999")
                .body("logout_token=good")
                .build());
    assertEquals(400, declared.status());
    String cookie = browser.cookies.get("__Host-oauth2_session");
    assertEquals(
        200, bff.handleBackchannel(post("logout_token=good", form + "; charset=utf-8")).status());
    assertNull(store.read(cookie));
    assertEquals(64, bff.backchannelMaxBodyBytes().orElseThrow());
    assertTrue(bff.hasBackchannelLogout());
  }

  private static String unsignedLogoutToken(String claims) {
    java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
    return encoder.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8))
        + "."
        + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8))
        + ".sig";
  }

  @Test
  void aReplayStoreRefusesASpentJti() throws Exception {
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    Bff bff =
        builder()
            .backchannelLogout(
                BackchannelLogout.of(token -> new LogoutCriteria("user-1", null))
                    .withReplayStore(MemoryDpopReplayStore.builder().build()))
            .build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    String form = "application/x-www-form-urlencoded";
    long exp = Instant.now().getEpochSecond() + 120;
    String token = unsignedLogoutToken("{\"jti\":\"j-1\",\"exp\":" + exp + "}");
    String cookie = browser.cookies.get("__Host-oauth2_session");
    assertEquals(200, bff.handleBackchannel(post("logout_token=" + token, form)).status());
    assertNull(store.read(cookie));
    HttpResponse replayed = bff.handleBackchannel(post("logout_token=" + token, form));
    assertEquals(400, replayed.status());
    assertEquals("invalid_request", body(replayed).get("error"));
    assertEquals("logout_token already used", body(replayed).get("error_description"));
    for (String claims :
        List.of(
            "{\"exp\":4000000000}",
            "{\"jti\":\"\",\"exp\":4000000000}",
            "{\"jti\":7,\"exp\":4000000000}",
            "{\"jti\":\"j-2\"}",
            "{\"jti\":\"j-2\",\"exp\":\"soon\"}",
            "{\"jti\":\"j-2\",\"exp\":1e300}")) {
      assertEquals(
          "invalid logout_token",
          body(bff.handleBackchannel(post("logout_token=" + unsignedLogoutToken(claims), form)))
              .get("error_description"),
          claims);
    }
    assertEquals(
        "invalid logout_token",
        body(bff.handleBackchannel(post("logout_token=tok", form))).get("error_description"));
    String fresh = unsignedLogoutToken("{\"jti\":\"j-2\",\"exp\":" + exp + "}");
    assertEquals(200, bff.handleBackchannel(post("logout_token=" + fresh, form)).status());
  }

  private static HttpRequest post(String body, String contentType) {
    return HttpRequest.builder("POST", URI.create(ORIGIN + "/auth/backchannel"))
        .header("content-type", contentType)
        .body(body)
        .build();
  }

  @Test
  void aSessionPastItsMaxAgeIsSignedOut() throws Exception {
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    Bff bff = builder().sessionMaxAge(Duration.ofHours(1)).build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    clock.advance(Duration.ofHours(2));
    HttpResponse probe =
        browser.receive(bff.handleSession(browser.request("GET", "/auth/session", "x-csrf", "1")));
    assertEquals(false, body(probe).get("isAuthenticated"));
    assertFalse(browser.cookies.containsKey("__Host-oauth2_session"));
  }

  @Test
  void aNewSignInReplacesTheOldSessionAndSharedModeUpdatesIt() throws Exception {
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    server.token(200, tokenResponse("at-2", null, idToken("user-1", c -> {})));
    Bff own = builder().build();
    Browser browser = new Browser();
    signIn(own, browser, null);
    String first = browser.cookies.get("__Host-oauth2_session");
    signIn(own, browser, null);
    assertNull(store.read(first));
    assertNotNull(store.read(browser.cookies.get("__Host-oauth2_session")));

    server.token(200, tokenResponse("at-3", null, idToken("user-1", c -> {})));
    server.token(200, tokenResponse("at-4", null, idToken("user-1", c -> {})));
    Bff shared = builder().sessionMode(SessionMode.SHARED).build();
    Browser other = new Browser();
    signIn(shared, other, null);
    String kept = other.cookies.get("__Host-oauth2_session");
    assertTrue(other.lastSetCookies.stream().noneMatch(c -> c.contains("Max-Age=1209600")));
    signIn(shared, other, null);
    assertEquals(kept, other.cookies.get("__Host-oauth2_session"));
    assertEquals("at-4", store.read(kept).tokens().accessToken().expose());
  }

  @Test
  void aStrictCookieRecordsTheSessionForPendingSignIns() throws Exception {
    server.token(200, tokenResponse("at-1", null, idToken("user-1", c -> {})));
    server.token(200, tokenResponse("at-2", null, idToken("user-1", c -> {})));
    Bff bff =
        builder()
            .cookie(
                BffCookieOptions.DEFAULTS.withCookie(
                    CookieOptions.DEFAULTS.withSameSite(SameSite.STRICT)))
            .build();
    Browser browser = new Browser();
    String stateA =
        query(location(browser.receive(bff.handleLogin(browser.request("GET", "/auth/login")))))
            .get("state");
    String stateB =
        query(location(browser.receive(bff.handleLogin(browser.request("GET", "/auth/login")))))
            .get("state");
    browser.receive(
        bff.handleCallback(browser.request("GET", "/auth/callback?code=a&state=" + stateA)));
    String first = browser.cookies.get("__Host-oauth2_session");
    assertTrue(browser.cookies.get("__Host-oauth2_login_state").contains(".s"));
    // A cross-site callback carries no Strict session cookie; the login state still names it.
    browser.cookies.remove("__Host-oauth2_session");
    browser.receive(
        bff.handleCallback(browser.request("GET", "/auth/callback?code=b&state=" + stateB)));
    assertNotNull(browser.cookies.get("__Host-oauth2_session"));
    assertNull(store.read(first));
  }

  @Test
  void anOversizedCookieSessionIsRefused() throws Exception {
    EncryptedCookieSessionStore cookies =
        EncryptedCookieSessionStore.builder(Secret.of("0123456789abcdef0123456789abcdef"))
            .clock(clock)
            .build();
    server.token(
        200,
        tokenResponse(
            "a".repeat(4000), null, idToken("user-1", c -> c.put("big", "b".repeat(100)))));
    Bff bff =
        Bff.builder(client(), REDIRECT, cookies, pending()).scope("openid").clock(clock).build();
    HttpResponse callback = signIn(bff, new Browser(), null);
    assertEquals(400, callback.status());
    assertEquals("server_error", body(callback).get("error"));
  }

  @Test
  void loginContinuationUsesTheBffsSettings() throws Exception {
    Bff bff = builder().defaultReturnTo("/home").build();
    assertEquals("/auth/login?return_to=%2Fhome", bff.loginContinuation("https://evil.example"));
    bff.handleLogin(new Browser().request("GET", "/auth/login"));
    assertEquals("/authorize?x=1", bff.loginContinuation("/authorize?x=1"));
    assertEquals("__Host-oauth2_session", bff.cookieName());
    assertEquals("__Host-oauth2_login_state", bff.loginStateCookieName());
    assertEquals("x-csrf", bff.csrfHeaderName().orElseThrow());
    assertTrue(builder().csrf(CsrfOptions.DISABLED).build().csrfHeaderName().isEmpty());
    assertEquals(store, bff.sessionStore());
    assertEquals(clock, bff.clock());
    assertEquals("/auth", bff.paths().basePath());
    assertFalse(bff.hasBackchannelLogout());
    assertTrue(bff.toString().contains("__Host-oauth2_session"));
  }

  @Test
  void forwardedParamsReachTheAuthorizeRequest() throws Exception {
    Bff bff = builder().forwardedParam("login_hint").forwardedParam("ui_locales").build();
    HttpResponse login =
        bff.handleLogin(new Browser().request("GET", "/auth/login?login_hint=a%40b&x=1"));
    Map<String, String> query = query(location(login));
    assertEquals("a@b", query.get("login_hint"));
    assertNull(query.get("ui_locales"));
    assertNull(query.get("x"));
    Bff scoped =
        Bff.builder(client(), REDIRECT, store, pending())
            .forwardedParam("scope")
            .extraParam("max_age", "300")
            .clock(clock)
            .build();
    Map<String, String> forwarded =
        query(
            location(scoped.handleLogin(new Browser().request("GET", "/auth/login?scope=openid"))));
    assertEquals("openid", forwarded.get("scope"));
    assertEquals("300", forwarded.get("max_age"));
  }

  @Test
  void aLoginThatCannotStartAnswersAServerError() {
    server.metadata.put("issuer", "https://other.example");
    OAuth2Exception error =
        assertThrows(
            OAuth2Exception.class,
            () -> builder().build().handleLogin(new Browser().request("GET", "/auth/login")));
    assertEquals("server_error", error.code().value());
  }

  @Test
  void buildRefusesConfigurationsThatCannotWork() {
    List<Map.Entry<String, Runnable>> cases = new ArrayList<>();
    cases.add(
        Map.entry(
            "DPoP",
            () ->
                Bff.builder(
                        DirectClient.builder("bff")
                            .issuer(ISSUER)
                            .dpopKey(DpopKey.generate())
                            .transport(server)
                            .build(),
                        REDIRECT,
                        store,
                        pending())
                    .build()));
    cases.add(
        Map.entry(
            "issuer",
            () ->
                Bff.builder(
                        DirectClient.builder("bff")
                            .endpoint("token_endpoint", ISSUER + "/token")
                            .transport(server)
                            .build(),
                        REDIRECT,
                        store,
                        pending())
                    .build()));
    cases.add(
        Map.entry(
            "redirect URI",
            () -> Bff.builder(client(), "/auth/callback", store, pending()).build()));
    cases.add(
        Map.entry(
            "redirect URI", () -> Bff.builder(client(), "ftp://x/cb", store, pending()).build()));
    cases.add(
        Map.entry(
            "redirect URI",
            () -> Bff.builder(client(), "https://x/cb#f", store, pending()).build()));
    cases.add(
        Map.entry(
            "redirect URI",
            () -> Bff.builder(client(), "https://x/c b", store, pending()).build()));
    cases.add(
        Map.entry(
            "basePath", () -> builder().paths(BffPaths.DEFAULTS.withBasePath("auth")).build()));
    cases.add(
        Map.entry(
            "must sit under",
            () -> builder().paths(BffPaths.DEFAULTS.withLogin("/login")).build()));
    cases.add(
        Map.entry(
            "must start with",
            () -> builder().paths(BffPaths.DEFAULTS.withBasePath("").withLogin("login")).build()));
    cases.add(
        Map.entry(
            "repeats",
            () -> builder().paths(BffPaths.DEFAULTS.withSession("/auth/login/")).build()));
    cases.add(
        Map.entry(
            "shorter than the session",
            () ->
                builder()
                    .cookie(
                        BffCookieOptions.DEFAULTS.withMaxAge(CookieMaxAge.of(Duration.ofDays(1))))
                    .build()));
    cases.add(
        Map.entry(
            "store's max age",
            () ->
                Bff.builder(
                        client(),
                        REDIRECT,
                        EncryptedCookieSessionStore.builder(
                                Secret.of("0123456789abcdef0123456789abcdef"))
                            .maxAge(Duration.ofDays(30))
                            .build(),
                        pending())
                    .build()));
    cases.add(Map.entry("longer than zero", () -> builder().sessionMaxAge(Duration.ZERO).build()));
    cases.add(Map.entry("400 days", () -> builder().loginStateTtl(Duration.ofDays(401)).build()));
    cases.add(Map.entry("maxReturnToLength", () -> builder().maxReturnToLength(0).build()));
    cases.add(
        Map.entry(
            "BackchannelLogoutStore",
            () ->
                Bff.builder(
                        client(),
                        REDIRECT,
                        EncryptedCookieSessionStore.builder(
                                Secret.of("0123456789abcdef0123456789abcdef"))
                            .build(),
                        pending())
                    .backchannelLogout(BackchannelLogout.of(t -> null))
                    .build()));
    cases.add(
        Map.entry(
            "maxEntries",
            () ->
                builder()
                    .rotatedCookieGrace(new RotatedCookieGrace(Duration.ofSeconds(1), 0))
                    .build()));
    cases.add(
        Map.entry(
            "rotatedCookieGrace ttl",
            () -> builder().rotatedCookieGrace(new RotatedCookieGrace(Duration.ZERO, 1)).build()));
    cases.add(
        Map.entry("refreshSkew", () -> builder().refreshSkew(Duration.ofSeconds(-1)).build()));
    cases.add(Map.entry("letters, digits", () -> builder().extraParam("a b", "x").build()));
    cases.add(Map.entry("reserves", () -> builder().extraParam("State", "x").build()));
    cases.add(Map.entry("reserves", () -> builder().forwardedParam("dpop_jkt").build()));
    cases.add(
        Map.entry(
            "while the BFF's scope is set", () -> builder().extraParam("scope", "x").build()));
    cases.add(
        Map.entry("authentication control", () -> builder().forwardedParam("ACR_values").build()));
    cases.add(
        Map.entry(
            "while extraParams sets",
            () -> builder().extraParam("prompt", "x").forwardedParam("Prompt").build()));
    cases.add(
        Map.entry(
            "not a non-negative integer", () -> builder().extraParam("max_age", "-1").build()));
    cases.add(
        Map.entry(
            "not a non-negative integer",
            () -> builder().extraParam("max_age", "99999999999999999").build()));
    cases.add(
        Map.entry(
            "requires Secure",
            () ->
                builder()
                    .cookie(
                        BffCookieOptions.DEFAULTS.withCookie(
                            CookieOptions.DEFAULTS.withSecure(false).withSameSite(SameSite.NONE)))
                    .build()));
    for (Map.Entry<String, Runnable> c : cases) {
      IllegalArgumentException error =
          assertThrows(IllegalArgumentException.class, c.getValue()::run, c.getKey());
      assertTrue(error.getMessage().contains(c.getKey()), error.getMessage());
    }
    assertNotNull(builder().paths(BffPaths.DEFAULTS.withBasePath("")).build());
    assertNotNull(
        builder().cookie(BffCookieOptions.DEFAULTS.withMaxAge(CookieMaxAge.session())).build());
    assertNotNull(builder().extraParam("max_age", "60").extraParam("MAX_AGE", "30").build());
    assertNotNull(builder().rotatedCookieGrace(null).maxReturnToLength(null).build());
  }

  /** The upstream API: answers a scripted response and records what reached it. */
  private static final class Upstream implements HttpTransport {
    final Deque<HttpResponse> answers = new ArrayDeque<>();
    final List<HttpRequest> received = new ArrayList<>();
    boolean down;

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      received.add(request);
      if (down) {
        throw new java.io.IOException("down");
      }
      HttpResponse next = answers.poll();
      return next != null ? next : HttpResponse.of(200, HttpHeaders.EMPTY, "{}");
    }
  }

  private BffProxy proxy(Bff bff, Upstream upstream) {
    return bff.proxy(
        "https://api.example/v1?pinned=1",
        ProxyOptions.DEFAULTS.withStripPrefix("/api/").withTransport(upstream));
  }

  @Test
  void theProxyForwardsWithTheAccessTokenAndFiltersHeaders() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Upstream upstream = new Upstream();
    upstream.answers.add(
        HttpResponse.of(
            200,
            HttpHeaders.of(
                "set-cookie", "up=1; Path=/",
                "location", "/v1/next?a=1#f",
                "content-location", "https://other.example/v1/x",
                "x-up", "1",
                "connection", "x-hop",
                "x-hop", "1",
                "content-length", "2",
                "vary", "Accept",
                "cache-control", "max-age=60"),
            "{}"));
    BffProxy proxy = proxy(bff, upstream);
    HttpResponse response =
        proxy.handle(
            browser.request(
                "POST",
                "/api/items?page=2&pinned=x",
                "x-csrf",
                "1",
                "accept",
                "application/json",
                "proxy-authorization",
                "Basic x",
                "x-forwarded-for",
                "6.6.6.6",
                "authorization",
                "Bearer evil"));
    assertEquals(200, response.status());
    HttpRequest sent = upstream.received.get(0);
    assertEquals("https://api.example/v1/items?page=2&pinned=1", sent.uri().toString());
    assertEquals("POST", sent.method());
    assertEquals("Bearer at-1", sent.headers().first("authorization").orElseThrow());
    assertEquals("application/json", sent.headers().first("accept").orElseThrow());
    assertTrue(sent.headers().first("cookie").isEmpty());
    assertTrue(sent.headers().first("x-csrf").isEmpty());
    assertTrue(sent.headers().first("proxy-authorization").isEmpty());
    assertTrue(sent.headers().first("x-forwarded-for").isEmpty());
    assertEquals("/api/next?a=1#f", response.headers().first("location").orElseThrow());
    assertEquals(
        "https://other.example/v1/x", response.headers().first("content-location").orElseThrow());
    assertEquals("1", response.headers().first("x-up").orElseThrow());
    assertTrue(response.headers().first("set-cookie").isEmpty());
    assertTrue(response.headers().first("x-hop").isEmpty());
    assertTrue(response.headers().first("content-length").isEmpty());
    assertEquals("Accept, Cookie", response.headers().first("vary").orElseThrow());
    assertEquals("private, max-age=60", response.headers().first("cache-control").orElseThrow());
    assertEquals("nosniff", response.headers().first("x-content-type-options").orElseThrow());
    assertEquals(URI.create("https://api.example/v1?pinned=1"), proxy.base());
    assertTrue(proxy.toString().contains("api.example"));
  }

  private HttpHeaders proxied(String target, ProxyOptions options, String... upstreamHeaders)
      throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Upstream upstream = new Upstream();
    upstream.answers.add(HttpResponse.of(200, HttpHeaders.of(upstreamHeaders), "{}"));
    return bff.proxy(target, options.withTransport(upstream))
        .handle(browser.request("GET", "/api/items?q=1", "x-csrf", "1"))
        .headers();
  }

  @Test
  void theProxyKeepsAnUpstreamUrlItsMountWouldTurnIntoAnotherSite() throws Exception {
    for (String path : List.of("//other.example/x", "//")) {
      HttpHeaders headers =
          proxied(
              "https://api.example",
              ProxyOptions.DEFAULTS,
              "location",
              "https://api.example" + path,
              "content-location",
              "https://api.example" + path);
      assertEquals("https://api.example" + path, headers.first("location").orElseThrow());
      assertEquals("https://api.example" + path, headers.first("content-location").orElseThrow());
    }
    assertEquals(
        "/next",
        proxied(
                "https://api.example",
                ProxyOptions.DEFAULTS,
                "location",
                "https://api.example/next")
            .first("location")
            .orElseThrow());
    assertEquals(
        "/api//other.example/x",
        proxied(
                "https://api.example",
                ProxyOptions.DEFAULTS.withStripPrefix("/api"),
                "location",
                "https://api.example//other.example/x")
            .first("location")
            .orElseThrow());
  }

  @Test
  void theProxyResolvesAnUpstreamUrlAsABrowserWouldBeforeMappingIt() throws Exception {
    Map<String, String> expected = new LinkedHashMap<>();
    for (String outside :
        List.of(
            "https://api.example/v1/../auth/logout",
            "https://api.example/v1/%2e%2E/auth/logout",
            "https://api.example/v1/..",
            "https://api.example/v10/x")) {
      expected.put(outside, outside);
    }
    expected.put("https://api.example/v1/a/../b", "/api/b");
    expected.put("https://api.example/v1/a/.", "/api/a/");
    expected.put("https://api.example/../v1/a", "/api/a");
    expected.put("next", "/api/next");
    expected.put("?page=2", "/api/items?page=2");
    expected.put("#part", "/api/items?q=1#part");
    expected.put("", "/api/items?q=1");
    for (Map.Entry<String, String> entry : expected.entrySet()) {
      HttpHeaders headers =
          proxied(
              "https://api.example/v1",
              ProxyOptions.DEFAULTS.withStripPrefix("/api"),
              "location",
              entry.getKey());
      assertEquals(entry.getValue(), headers.first("location").orElseThrow(), entry.getKey());
    }
  }

  @Test
  void theProxyDropsTheUpstreamsCorsHeaders() throws Exception {
    HttpHeaders headers =
        proxied(
            "https://api.example",
            ProxyOptions.DEFAULTS,
            "Access-Control-Allow-Origin",
            "https://other.example",
            "access-control-allow-credentials",
            "true",
            "x-up",
            "1");
    assertTrue(headers.first("access-control-allow-origin").isEmpty());
    assertTrue(headers.first("access-control-allow-credentials").isEmpty());
    assertEquals("1", headers.first("x-up").orElseThrow());
  }

  @Test
  void theProxyKeepsResponsesOutOfSharedCaches() throws Exception {
    Map<String, String> expected =
        Map.of(
            "public, max-age=60, s-maxage=600",
            "private, max-age=60",
            "Public, S-MaxAge=600",
            "private",
            "private=\"x-up\", max-age=60",
            "private, private=\"x-up\", max-age=60",
            "max-age=60, Private",
            "max-age=60, Private",
            "no-store",
            "no-store",
            " , ",
            "private");
    for (Map.Entry<String, String> entry : expected.entrySet()) {
      assertEquals(
          entry.getValue(),
          proxied("https://api.example", ProxyOptions.DEFAULTS, "cache-control", entry.getKey())
              .first("cache-control")
              .orElseThrow(),
          entry.getKey());
    }
  }

  @Test
  void theProxyRefusesWhatItCannotForward() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Upstream upstream = new Upstream();
    BffProxy proxy = proxy(bff, upstream);
    assertEquals(403, proxy.handle(browser.request("GET", "/api/items")).status());
    assertEquals(
        400,
        proxy.handle(browser.request("GET", "/api/items%2F..%2Fadmin", "x-csrf", "1")).status());
    HttpResponse anonymous = proxy.handle(new Browser().request("GET", "/api/items"));
    assertEquals(401, anonymous.status());
    assertEquals(
        "Bearer error=\"invalid_token\"",
        anonymous.headers().first("www-authenticate").orElseThrow());
    upstream.down = true;
    assertEquals(502, proxy.handle(browser.request("GET", "/api/items", "x-csrf", "1")).status());
    assertEquals(1, upstream.received.size());
    assertThrows(
        IllegalArgumentException.class, () -> bff.proxy("/relative", ProxyOptions.DEFAULTS));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            bff.proxy(
                "https://api.example", ProxyOptions.DEFAULTS.withForwardHeaders(List.of("a b"))));
    assertThrows(
        IllegalArgumentException.class, () -> ProxyOptions.DEFAULTS.withTimeout(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class, () -> ProxyOptions.DEFAULTS.withMaxResponseBytes(0));
    assertNotNull(
        bff.proxy(
            "https://api.example",
            ProxyOptions.DEFAULTS
                .withForwardHeaders(List.of("Cookie", "x-tenant"))
                .withRetryOn401(false)));
  }

  @Test
  void theProxyRetriesAnInvalidTokenAnswerAfterARefresh() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Upstream upstream = new Upstream();
    HttpHeaders challenge = HttpHeaders.of("www-authenticate", "Bearer error=\"invalid_token\"");
    upstream.answers.add(HttpResponse.of(401, challenge, ""));
    server.token(200, tokenResponse("at-2", "rt-2", null));
    BffProxy proxy = proxy(bff, upstream);
    HttpResponse retried =
        browser.receive(proxy.handle(browser.request("GET", "/api/items", "x-csrf", "1")));
    assertEquals(200, retried.status());
    assertEquals(
        "Bearer at-2", upstream.received.get(1).headers().first("authorization").orElseThrow());

    upstream.answers.add(HttpResponse.of(401, challenge, ""));
    server.token(400, "{\"error\":\"invalid_grant\"}");
    HttpResponse ended =
        browser.receive(proxy.handle(browser.request("GET", "/api/items", "x-csrf", "1")));
    assertEquals(401, ended.status());
    assertEquals("session refresh failed", body(ended).get("error_description"));
    assertFalse(browser.cookies.containsKey("__Host-oauth2_session"));
  }

  @Test
  void recognizesInvalidTokenChallenges() {
    assertTrue(
        BffProxy.isInvalidTokenChallenge(
            401, HttpHeaders.of("www-authenticate", "Bearer realm=\"x\", error = invalid_token")));
    assertFalse(
        BffProxy.isInvalidTokenChallenge(
            403, HttpHeaders.of("www-authenticate", "Bearer error=\"invalid_token\"")));
    assertFalse(
        BffProxy.isInvalidTokenChallenge(
            401, HttpHeaders.of("www-authenticate", "Bearer error=\"insufficient_scope\"")));
    for (String other :
        List.of(
            "Bearer realm=\"api\", DPoP error=\"invalid_token\"",
            "DPoP error=\"invalid_token\"",
            "Bearer error_description=\"not error=invalid_token\"",
            "Bearer error=\"invalid_token_type\"")) {
      assertFalse(
          BffProxy.isInvalidTokenChallenge(401, HttpHeaders.of("www-authenticate", other)), other);
    }
    assertFalse(BffProxy.isInvalidTokenChallenge(401, HttpHeaders.EMPTY));
  }

  record App(String id) implements com.udibo.oauth2.Client {}

  record Member(String id) implements com.udibo.oauth2.User {}

  @Test
  void protectAuthenticatesTheSessionOrTheRequestsOwnToken() throws Exception {
    server.token(200, tokenResponse("at-1", "rt-1", idToken("user-1", c -> {})));
    Bff bff = builder().build();
    Browser browser = new Browser();
    signIn(bff, browser, null);
    Map<String, com.udibo.oauth2.Token<App, Member>> tokens = new LinkedHashMap<>();
    for (String access : List.of("at-1", "mine")) {
      tokens.put(
          access,
          com.udibo.oauth2.Token.<App, Member>builder(Secret.of(access), new App("app"))
              .user(new Member("u1"))
              .scope(com.udibo.oauth2.Scope.of("read"))
              .accessTokenExpiresAt(clock.instant().plusSeconds(600))
              .build());
    }
    com.udibo.oauth2.ResourceServer<App, Member> resource =
        com.udibo.oauth2.ResourceServer.<App, Member>builder(tokens::get).clock(clock).build();

    Protected<App, Member> session =
        bff.protect(resource, browser.request("GET", "/page", "x-csrf", "1"), null);
    assertEquals(
        "at-1",
        assertInstanceOf(Protected.Authenticated.class, session).token().accessToken().expose());
    Protected<App, Member> own =
        bff.protect(
            resource,
            new Browser().request("GET", "/page", "authorization", "Bearer mine"),
            com.udibo.oauth2.Scope.of("read"));
    assertInstanceOf(Protected.Authenticated.class, own);
    Protected<App, Member> scoped =
        bff.protect(
            resource,
            browser.request("GET", "/page", "x-csrf", "1"),
            com.udibo.oauth2.Scope.of("admin"));
    assertEquals(403, assertInstanceOf(Protected.Respond.class, scoped).response().status());
    Protected<App, Member> anonymous =
        bff.protect(resource, new Browser().request("GET", "/page", "host", "app.example"), null);
    HttpResponse refusal = assertInstanceOf(Protected.Respond.class, anonymous).response();
    assertEquals(401, refusal.status());
    assertTrue(refusal.headers().first("www-authenticate").isPresent());
    assertEquals(
        403,
        assertInstanceOf(
                Protected.Respond.class, bff.protect(resource, browser.request("GET", "/"), null))
            .response()
            .status());
    clock.advance(Duration.ofHours(1));
    server.token(503, "{}");
    assertEquals(
        502,
        assertInstanceOf(
                Protected.Respond.class,
                bff.protect(resource, browser.request("GET", "/", "x-csrf", "1"), null))
            .response()
            .status());
  }
}
