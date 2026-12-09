package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** One user's session as an application client. */
class DirectApplicationClientTest {
  private static final String ISSUER = "https://as.example";
  private static final String REDIRECT = "https://app.example/callback";
  private static final String API = "https://api.example";
  private static final long NOW = 1767225600L;

  /** A clock tests move. */
  private static final class MutableClock extends Clock {
    Instant now = Instant.ofEpochSecond(NOW);

    @Override
    public ZoneId getZone() {
      return java.time.ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /** The issuer and the API: answers by URL; the token endpoint answers {@code tokenResponse}. */
  private static final class Server implements HttpTransport {
    final Map<String, String> documents = new LinkedHashMap<>();
    final List<HttpRequest> sent = new ArrayList<>();
    String tokenResponse = "";

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      sent.add(request);
      String url = request.uri().toString();
      String body = url.equals(ISSUER + "/token") ? tokenResponse : documents.get(url);
      return body == null
          ? HttpResponse.of(404, HttpHeaders.EMPTY, "")
          : HttpResponse.of(200, HttpHeaders.of("Content-Type", "application/json"), body);
    }

    boolean requested(String url) {
      return sent.stream().anyMatch(r -> r.uri().toString().equals(url));
    }
  }

  private final MutableClock clock = new MutableClock();
  private final Server server = new Server();

  DirectApplicationClientTest() {
    server.documents.put(ISSUER + "/.well-known/oauth-authorization-server", metadata(""));
    server.documents.put(ISSUER + "/jwks", Json.write(Map.of("keys", List.of(publicKey()))));
    server.documents.put(API + "/things", "{\"ok\":true}");
    server.documents.put(ISSUER + "/revoke", "{}");
  }

  private static String metadata(String extra) {
    return "{\"issuer\":\""
        + ISSUER
        + "\",\"token_endpoint\":\""
        + ISSUER
        + "/token\","
        + "\"authorization_endpoint\":\""
        + ISSUER
        + "/authorize\","
        + "\"revocation_endpoint\":\""
        + ISSUER
        + "/revoke\","
        + "\"jwks_uri\":\""
        + ISSUER
        + "/jwks\""
        + extra
        + "}";
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> privateKey() {
    return (Map<String, Object>)
        ((Map<String, Object>) Fixtures.vector("jws.json").get("keys")).get("es256-a");
  }

  private static Map<String, Object> publicKey() {
    Map<String, Object> jwk = new LinkedHashMap<>(privateKey());
    jwk.remove("d");
    return jwk;
  }

  private static String idToken() {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", ISSUER);
    claims.put("aud", "app");
    claims.put("sub", "user-1");
    claims.put("name", "Ada");
    claims.put("iat", NOW - 10);
    claims.put("exp", NOW + 600);
    Map<String, Object> header = new LinkedHashMap<>();
    header.put("alg", "ES256");
    header.put("kid", "es256-a");
    return Jws.sign(header, claims, Jwk.importPrivate(privateKey()));
  }

  private static String tokenResponse(boolean idToken, boolean refresh, String scope) {
    return "{\"access_token\":\"at-1\",\"token_type\":\"Bearer\",\"expires_in\":300"
        + (idToken ? ",\"id_token\":\"" + idToken() + "\"" : "")
        + (refresh ? ",\"refresh_token\":\"rt-1\"" : "")
        + (scope.isEmpty() ? "" : ",\"scope\":\"" + scope + "\"")
        + "}";
  }

  private DirectClient.Builder clientBuilder() {
    return DirectClient.builder("app").issuer(ISSUER).clock(clock).transport(server);
  }

  private DirectApplicationClient app(DirectClient client) {
    return client
        .newSession()
        .applicationClient(
            AuthorizeOptions.builder(REDIRECT).scope(Scope.of("openid", "profile")).build(), API);
  }

  private static String param(String url, String name) {
    for (Map.Entry<String, String> pair : FormUrl.parse(URI.create(url).getRawQuery())) {
      if (pair.getKey().equals(name)) {
        return pair.getValue();
      }
    }
    return null;
  }

  private void signIn(DirectApplicationClient app, String returnTo) throws Exception {
    String url = app.login(returnTo);
    CodeExchange exchange =
        app.session().callback(REDIRECT + "?code=c&state=" + param(url, "state"));
    assertEquals(returnTo, exchange.returnTo());
  }

  @Test
  void signsInReportsTheSessionAndSendsRequests() throws Exception {
    DirectApplicationClient app = app(clientBuilder().build());
    assertSame(SessionState.SIGNED_OUT, app.getSession());
    assertNull(app.getUser());
    List<ClientEvent> events = new ArrayList<>();
    Runnable stop = app.subscribe(events::add);

    server.tokenResponse = tokenResponse(true, true, "openid profile");
    String url = app.login("/home");
    assertEquals("openid profile", param(url, "scope"));
    assertEquals(REDIRECT, param(url, "redirect_uri"));
    signIn(app, "/home");
    SessionState state = app.getSession();
    assertTrue(state.isAuthenticated());
    assertEquals("Ada", state.user().get("name"));
    assertEquals(Duration.ofMinutes(5), state.sessionExpiresIn());
    assertNull(state.logoutUrl());
    assertEquals("user-1", app.getUser().get("sub"));
    assertTrue(events.stream().anyMatch(ClientEvent.Authenticated.class::isInstance));

    HttpResponse response =
        app.send(HttpRequest.builder("GET", URI.create(API + "/things")).build());
    assertEquals(200, response.status());
    assertEquals(
        "Bearer at-1",
        server.sent.get(server.sent.size() - 1).headers().first("Authorization").orElse(""));
    assertThrows(
        IllegalArgumentException.class,
        () -> app.send(HttpRequest.builder("GET", URI.create("https://evil.example/x")).build()));

    // Renewal refreshes, then reports.
    server.tokenResponse = tokenResponse(true, true, "openid profile");
    clock.now = clock.now.plusSeconds(100);
    assertEquals(Duration.ofMinutes(5), app.renewSession().sessionExpiresIn());
    assertTrue(events.stream().anyMatch(ClientEvent.TokenRefreshed.class::isInstance));
    stop.run();
    assertTrue(app.toString().contains(API));
  }

  @Test
  void anExpiredAccessTokenWithARefreshTokenIsStillASession() throws Exception {
    DirectApplicationClient app = app(clientBuilder().build());
    server.tokenResponse = tokenResponse(false, true, "");
    signIn(app, null);
    clock.now = clock.now.plusSeconds(301);
    SessionState state = app.getSession();
    assertTrue(state.isAuthenticated());
    assertEquals(Duration.ZERO, state.sessionExpiresIn());
    assertNull(state.user());

    DirectApplicationClient plain = app(clientBuilder().build());
    server.tokenResponse = tokenResponse(false, false, "");
    clock.now = Instant.ofEpochSecond(NOW);
    signIn(plain, null);
    assertTrue(plain.getSession().isAuthenticated());
    assertNull(plain.getUser(), "no ID token, no UserInfo endpoint");
    clock.now = clock.now.plusSeconds(301);
    assertSame(SessionState.SIGNED_OUT, plain.getSession());
    // Nothing to refresh: renewal just reports.
    assertSame(SessionState.SIGNED_OUT, plain.renewSession());
  }

  @Test
  void theUserComesFromUserInfoWithoutAnIdToken() throws Exception {
    server.documents.put(
        ISSUER + "/.well-known/oauth-authorization-server",
        metadata(",\"userinfo_endpoint\":\"" + ISSUER + "/userinfo\""));
    server.documents.put(ISSUER + "/userinfo", "{\"sub\":\"user-1\",\"email\":\"a@b.example\"}");
    DirectApplicationClient discovered = app(clientBuilder().build());
    server.tokenResponse = tokenResponse(false, false, "openid");
    signIn(discovered, null);
    assertEquals("a@b.example", discovered.getUser().get("email"));

    DirectApplicationClient withoutOpenid = app(clientBuilder().build());
    server.tokenResponse = tokenResponse(false, false, "profile");
    signIn(withoutOpenid, null);
    assertNull(withoutOpenid.getUser());

    DirectApplicationClient configured =
        app(clientBuilder().endpoint("userinfo_endpoint", ISSUER + "/userinfo").build());
    server.tokenResponse = tokenResponse(false, false, "");
    signIn(configured, null);
    assertEquals("a@b.example", configured.getUser().get("email"));
  }

  @Test
  void logoutClearsTheSessionAndReturnsTheEndSessionUrl() throws Exception {
    server.documents.put(
        ISSUER + "/.well-known/oauth-authorization-server",
        metadata(",\"end_session_endpoint\":\"" + ISSUER + "/logout\""));
    DirectApplicationClient app = app(clientBuilder().build());
    server.tokenResponse = tokenResponse(true, true, "openid");
    signIn(app, null);
    String url = app.logout("/bye?x=1");
    assertTrue(url.startsWith(ISSUER + "/logout?"), url);
    assertEquals("https://app.example/bye?x=1", param(url, "post_logout_redirect_uri"));
    assertEquals(idToken().length(), param(url, "id_token_hint").length());
    assertTrue(server.requested(ISSUER + "/revoke"));
    assertSame(SessionState.SIGNED_OUT, app.getSession());

    for (String outside :
        List.of("https://evil.example/", "//evil.example/x", "https://u@app.example/", "/a\\b")) {
      assertThrows(IllegalArgumentException.class, () -> app.logout(outside), outside);
    }
    String bare = app.logout(null);
    assertTrue(bare.startsWith(ISSUER + "/logout?"), bare);
    assertNull(param(bare, "id_token_hint"));
  }

  @Test
  void logoutWithoutAnIssuerOrEndSessionEndpointFinishesLocally() throws Exception {
    DirectClient fixed =
        DirectClient.builder("app")
            .endpoint("token_endpoint", ISSUER + "/token")
            .clock(clock)
            .transport(server)
            .build();
    DirectApplicationClient app =
        fixed.newSession().applicationClient(AuthorizeOptions.builder(REDIRECT).build(), API);
    assertNull(app.logout(null));
    assertEquals("https://app.example/later", app.logout("/later"));
  }

  @Test
  void refusesUnsafeConfiguration() {
    ClientSession session = clientBuilder().build().newSession();
    AuthorizeOptions login = AuthorizeOptions.builder(REDIRECT).build();
    for (String origin :
        List.of(
            "http://api.example",
            "https://api.example/path",
            "https://api.example?q",
            "https://u@api.example",
            "api.example",
            "https://api.example#f",
            "::")) {
      assertThrows(
          IllegalArgumentException.class, () -> session.applicationClient(login, origin), origin);
    }
    assertFalse(session.applicationClient(login, API + "/").toString().endsWith("/]"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            session.applicationClient(
                AuthorizeOptions.builder("http://app.example/callback").build(), API));
  }
}
