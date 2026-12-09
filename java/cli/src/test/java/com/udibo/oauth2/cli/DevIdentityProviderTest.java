package com.udibo.oauth2.cli;

import static com.udibo.oauth2.cli.IdpBrowser.ADMIN_TOKEN;
import static com.udibo.oauth2.cli.IdpBrowser.ORIGIN;
import static com.udibo.oauth2.cli.IdpBrowser.REDIRECT;
import static com.udibo.oauth2.cli.IdpBrowser.authorizePath;
import static com.udibo.oauth2.cli.IdpBrowser.hidden;
import static com.udibo.oauth2.cli.IdpBrowser.location;
import static com.udibo.oauth2.cli.IdpBrowser.param;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.ManualClock;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class DevIdentityProviderTest {
  private static IdpConfig config(String json) throws CommandException {
    return IdpConfig.parse(Json.parse(json));
  }

  private static Map<String, Object> jwtPayload(String jwt) {
    String payload = jwt.split("\\.", -1)[1];
    return Json.parseObject(Base64.getUrlDecoder().decode(payload));
  }

  @Test
  void completesTheCodeFlowWithPkceAndAnswersUserInfo() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse page = browser.get(authorizePath("dev-client"));
    assertEquals(200, page.status());
    assertTrue(page.bodyText().contains("Sign in as alice@example.com"));
    String callback = browser.code("dev-client");
    assertTrue(callback.startsWith(REDIRECT + "?"), callback);
    assertEquals("st", param(callback, "state"));
    Map<String, Object> tokens =
        browser.exchange("dev-client", "dev-secret", param(callback, "code"));
    assertEquals("Bearer", tokens.get("token_type"));
    assertNotNull(tokens.get("refresh_token"));
    Map<String, Object> idToken = jwtPayload((String) tokens.get("id_token"));
    assertEquals("user-alice", idToken.get("sub"));
    assertEquals("n1", idToken.get("nonce"));
    assertEquals(ORIGIN, idToken.get("iss"));

    HttpResponse userInfo =
        browser.get("/userinfo", "authorization", "Bearer " + tokens.get("access_token"));
    Map<String, Object> claims = Json.parseObject(userInfo.body());
    assertEquals("user-alice", claims.get("sub"));
    assertEquals("alice@example.com", claims.get("preferred_username"));
    assertEquals("alice@example.com", claims.get("email"));
  }

  @Test
  void releasesOnlyTheClaimsTheScopeAsksFor() {
    IdpBrowser browser = IdpBrowser.demo();
    String callback = browser.code("dev-public-client", "scope", "openid");
    Map<String, Object> tokens =
        browser.exchange("dev-public-client", null, param(callback, "code"));
    Map<String, Object> claims =
        Json.parseObject(
            browser
                .get("/userinfo", "authorization", "Bearer " + tokens.get("access_token"))
                .body());
    assertEquals("user-alice", claims.get("sub"));
    assertNull(claims.get("email"));
    assertNull(claims.get("name"));
  }

  @Test
  void refusesAnAuthorizationRequestWithoutACodeChallenge() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse response =
        browser.get(
            "/authorize?"
                + IdpBrowser.encode(
                    "response_type", "code", "client_id", "dev-client", "redirect_uri", REDIRECT));
    assertEquals(302, response.status());
    assertEquals("invalid_request", param(location(response), "error"));
  }

  @Test
  void completesTheCodeFlowWithoutPkceWhenNotRequired() throws Exception {
    IdpBrowser browser = IdpBrowser.of(config("{\"requirePKCE\": false}"));
    HttpResponse page =
        browser.get(
            "/authorize?"
                + IdpBrowser.encode(
                    "response_type",
                    "code",
                    "client_id",
                    "dev-client",
                    "redirect_uri",
                    REDIRECT,
                    "scope",
                    "openid",
                    "state",
                    "st"));
    assertEquals(200, page.status(), page.headers().first("location").orElse(""));
    HttpResponse signedIn = browser.signIn(page, "alice@example.com", "password");
    String callback = location(browser.get(location(signedIn)));
    HttpResponse token =
        browser.form(
            "/token",
            "grant_type",
            "authorization_code",
            "client_id",
            "dev-client",
            "client_secret",
            "dev-secret",
            "code",
            param(callback, "code"),
            "redirect_uri",
            REDIRECT);
    assertEquals(200, token.status(), token.bodyText());
  }

  @Test
  void signsInFromTheSeededUserButtonOnlyOnLoopback() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse page = browser.get(authorizePath("dev-client"));
    HttpResponse signedIn =
        browser.form(
            "/login",
            "return_to",
            hidden(page, "return_to"),
            "form_token",
            hidden(page, "form_token"),
            "as",
            "alice@example.com");
    assertEquals(303, signedIn.status());
    assertNotNull(browser.cookies.get(DevIdentityProvider.SESSION_COOKIE));

    HttpResponse unknown =
        browser.form(
            "/login",
            "return_to",
            "/",
            "form_token",
            hidden(browser.get("/login?return_to=/"), "form_token"),
            "as",
            "bob");
    assertEquals(401, unknown.status());
    assertTrue(unknown.bodyText().contains("No seeded user named &quot;bob&quot;."));

    IdpBrowser remote =
        new IdpBrowser(
            IdpBrowser.provider(
                IdpConfig.defaults(),
                java.time.Clock.systemUTC(),
                false,
                null,
                List.of(SigningKey.generate(SigningAlgorithm.ES256))));
    HttpResponse remotePage = remote.get(authorizePath("dev-client"));
    assertFalse(remotePage.bodyText().contains("Sign in as"));
    HttpResponse refused =
        remote.form(
            "/login",
            "return_to",
            "/",
            "form_token",
            hidden(remotePage, "form_token"),
            "as",
            "alice@example.com");
    assertEquals(401, refused.status());
    assertTrue(refused.bodyText().contains("One-click sign-in is off"));
  }

  @Test
  void reRendersTheSignInPageOnABadPassword() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse page = browser.get(authorizePath("dev-client"));
    HttpResponse failed = browser.signIn(page, "alice@example.com", "wrong");
    assertEquals(401, failed.status());
    assertTrue(failed.bodyText().contains("Unknown username or password."));
    assertEquals(hidden(page, "return_to"), hidden(failed, "return_to"));
  }

  @Test
  void acceptsAFormTokenOnceAndOnlyWithinTenMinutes() {
    ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    IdpBrowser browser = IdpBrowser.of(IdpConfig.defaults(), clock);
    HttpResponse missing =
        browser.form(
            "/login", "return_to", "/", "username", "alice@example.com", "password", "password");
    assertEquals(403, missing.status());
    assertTrue(missing.bodyText().contains("This sign-in form expired"));

    HttpResponse page = browser.get("/login?return_to=/");
    assertEquals(303, browser.signIn(page, "alice@example.com", "password").status());
    assertEquals(403, browser.signIn(page, "alice@example.com", "password").status());

    HttpResponse later = browser.get("/login?return_to=/");
    clock.advance(Duration.ofMinutes(11));
    assertEquals(403, browser.signIn(later, "alice@example.com", "password").status());
  }

  @Test
  void dropsExpiredFormTokensWhenIssuingNewOnes() {
    ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    IdpBrowser browser = IdpBrowser.of(IdpConfig.defaults(), clock);
    HttpResponse first = browser.get("/login?return_to=/");
    clock.advance(Duration.ofMinutes(11));
    browser.get("/login?return_to=/");
    assertEquals(403, browser.signIn(first, "alice@example.com", "password").status());
    for (int i = 0; i < DevIdentityProvider.MAX_FORM_TOKENS + 5; i++) {
      browser.get("/login?return_to=/");
    }
    HttpResponse fresh = browser.get("/login?return_to=/");
    assertEquals(303, browser.signIn(fresh, "alice@example.com", "password").status());
  }

  @Test
  void treatsAMalformedSessionCookieAsNoSession() {
    IdpBrowser browser = IdpBrowser.demo();
    browser.cookies.put(DevIdentityProvider.SESSION_COOKIE, "%%%not-a-session");
    HttpResponse page = browser.get(authorizePath("dev-client"));
    assertEquals(200, page.status());
    assertTrue(page.bodyText().contains("Sign in"));
  }

  @Test
  void answersPromptNoneForASignedOutBrowserWithLoginRequired() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse response = browser.get(authorizePath("dev-client", "prompt", "none"));
    assertEquals(302, response.status());
    assertEquals("login_required", param(location(response), "error"));
  }

  @Test
  void showsTheSignInPageAgainForPromptLoginThenIssuesACode() {
    ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    IdpBrowser browser = IdpBrowser.of(IdpConfig.defaults(), clock);
    browser.code("dev-client");
    clock.advance(Duration.ofMinutes(1));
    HttpResponse again = browser.get(authorizePath("dev-client", "prompt", "login"));
    assertEquals(200, again.status());
    HttpResponse signedIn = browser.signIn(again, "alice@example.com", "password");
    HttpResponse back = browser.get(location(signedIn));
    assertEquals(302, back.status());
    assertNotNull(param(location(back), "code"));
  }

  @Test
  void showsTheSignInPageForASessionOlderThanMaxAge() {
    ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    IdpBrowser browser = IdpBrowser.of(IdpConfig.defaults(), clock);
    browser.code("dev-client");
    clock.advance(Duration.ofMinutes(5));
    assertEquals(200, browser.get(authorizePath("dev-client", "max_age", "60")).status());
    assertEquals(302, browser.get(authorizePath("dev-client", "max_age", "3600")).status());
  }

  @Test
  void acceptsTheAuthorizationRequestAsAFormPost() {
    IdpBrowser browser = IdpBrowser.demo();
    String query = URI.create(ORIGIN + authorizePath("dev-client")).getRawQuery();
    HttpResponse page = browser.post("/authorize", "application/x-www-form-urlencoded", query);
    assertEquals(200, page.status());
    assertTrue(hidden(page, "return_to").startsWith("/authorize?"));
    HttpResponse notAForm = browser.post("/authorize", "text/plain", "hello");
    assertEquals(400, notAForm.status());
  }

  @Test
  void refusesTheHostsItDoesNotServe() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse refused =
        browser.idpHandle(
            HttpRequest.builder("GET", URI.create(ORIGIN + "/")).header("host", "evil.example"));
    assertEquals(421, refused.status());
    assertTrue(
        refused.bodyText().contains("\\\"evil.example\\\"")
            || refused.bodyText().contains("evil.example"));
    HttpResponse noHost = browser.idpHandle(HttpRequest.builder("GET", URI.create(ORIGIN + "/")));
    assertEquals(421, noHost.status());
  }

  @Test
  void sendsSecurityHeadersAndTheStatusPage() throws Exception {
    IdpConfig config =
        config(
            "{\"users\": [{\"username\": \"<b>bob</b>\", \"password\": \"pw\"}],"
                + " \"clients\": [{\"id\": \"c<1>\", \"grants\": [\"client_credentials\"]}]}");
    IdpBrowser browser = IdpBrowser.of(config);
    HttpResponse page = browser.get("/");
    assertEquals(200, page.status());
    assertTrue(page.bodyText().contains("&lt;b&gt;bob&lt;/b&gt;"));
    assertFalse(page.bodyText().contains("<b>bob</b>"));
    assertTrue(page.bodyText().contains("c&lt;1&gt;"));
    assertEquals("nosniff", page.headers().first("x-content-type-options").orElse(null));
    assertTrue(page.headers().first("content-security-policy").isPresent());
    HttpResponse jwks = browser.get("/jwks");
    assertEquals("nosniff", jwks.headers().first("x-content-type-options").orElse(null));
  }

  @Test
  void servesDiscoveryWithThePinnedIssuer() {
    IdpBrowser browser = IdpBrowser.demo();
    Map<String, Object> oidc =
        Json.parseObject(browser.get("/.well-known/openid-configuration").body());
    assertEquals(ORIGIN, oidc.get("issuer"));
    assertEquals(ORIGIN + "/end_session", oidc.get("end_session_endpoint"));
    assertTrue(oidc.get("claims_supported") instanceof List<?>);
    Map<String, Object> oauth =
        Json.parseObject(browser.get("/.well-known/oauth-authorization-server").body());
    assertEquals(ORIGIN, oauth.get("issuer"));
    Map<String, Object> jwks = Json.parseObject(browser.get("/jwks").body());
    assertEquals(1, ((List<?>) jwks.get("keys")).size());
  }

  @Test
  void answersUnknownRoutesAndWrongMethods() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse missing = browser.get("/nope");
    assertEquals(404, missing.status());
    assertTrue(missing.bodyText().contains("no route for /nope"));
    HttpResponse token = browser.get("/token");
    assertEquals(405, token.status());
    assertEquals("POST", token.headers().first("allow").orElse(null));
    assertEquals(405, browser.get("/consent").status());
  }

  @Test
  void refusesAdminRequestsWithoutTheTokenOrFromABrowser() {
    IdpBrowser browser = IdpBrowser.demo();
    for (String path : List.of("/__admin/reset", "/__admin/session", "/__admin/tokens")) {
      assertEquals(401, browser.post(path, "application/json", "{}").status());
      assertEquals(
          401,
          browser
              .post(path, "application/json", "{}", "x-admin-token", "wrong-token-0000000")
              .status());
    }
    assertEquals(401, browser.get("/__admin/state").status());
    assertEquals(
        403,
        browser
            .post(
                "/__admin/reset",
                "application/json",
                "{}",
                "x-admin-token",
                ADMIN_TOKEN,
                "origin",
                "http://localhost:3000")
            .status());
    for (String type :
        List.of("text/plain", "application/x-www-form-urlencoded", "multipart/form-data")) {
      assertEquals(
          415, browser.post("/__admin/reset", type, "{}", "x-admin-token", ADMIN_TOKEN).status());
    }
    assertEquals(405, browser.get("/__admin/reset", "x-admin-token", ADMIN_TOKEN).status());
    assertEquals(405, browser.get("/__admin/session", "x-admin-token", ADMIN_TOKEN).status());
    assertEquals(405, browser.get("/__admin/tokens", "x-admin-token", ADMIN_TOKEN).status());
  }

  @Test
  void mintsTokensThroughTheAdminApi() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse minted =
        browser.admin(
            "/__admin/tokens",
            Map.of("clientId", "dev-client", "username", "alice@example.com", "scope", "openid"));
    assertEquals(200, minted.status(), minted.bodyText());
    Map<String, Object> tokens = Json.parseObject(minted.body());
    assertEquals("user-alice", jwtPayload((String) tokens.get("id_token")).get("sub"));

    HttpResponse introspected =
        browser.form(
            "/introspect",
            "token",
            (String) tokens.get("access_token"),
            "client_id",
            "dev-client",
            "client_secret",
            "dev-secret");
    assertEquals(true, Json.parseObject(introspected.body()).get("active"));
    HttpResponse revoked =
        browser.form(
            "/revoke",
            "token",
            (String) tokens.get("access_token"),
            "client_id",
            "dev-client",
            "client_secret",
            "dev-secret");
    assertEquals(200, revoked.status());

    Map<String, Object> publicTokens =
        Json.parseObject(
            browser
                .admin(
                    "/__admin/tokens",
                    Map.of(
                        "clientId",
                        "dev-public-client",
                        "userId",
                        "user-alice",
                        "redirectUri",
                        REDIRECT))
                .body());
    assertNotNull(publicTokens.get("access_token"));
  }

  @Test
  void refusesAdminTokenRequestsItCannotSatisfy() throws Exception {
    IdpBrowser browser =
        IdpBrowser.of(
            config(
                "{\"users\": [{\"username\": \"u\", \"password\": \"p\"}], \"clients\": ["
                    + "{\"id\": \"m2m\", \"secret\": \"s\", \"grants\": [\"client_credentials\"]},"
                    + "{\"id\": \"web\", \"redirectUris\": [\"http://localhost:3000/callback\"]}]}"));
    assertTrue(
        browser
            .admin("/__admin/tokens", Map.of("clientId", "web", "username", "nobody"))
            .bodyText()
            .contains("no seeded user matched"));
    assertTrue(
        browser
            .admin("/__admin/tokens", Map.of("username", "u"))
            .bodyText()
            .contains("\\\"clientId\\\" is required"));
    assertTrue(
        browser
            .admin("/__admin/tokens", Map.of("clientId", "nope", "username", "u"))
            .bodyText()
            .contains("unknown client"));
    assertTrue(
        browser
            .admin("/__admin/tokens", Map.of("clientId", "m2m", "username", "u"))
            .bodyText()
            .contains("is not registered for the authorization_code grant"));
    HttpResponse badRedirect =
        browser.admin(
            "/__admin/tokens",
            Map.of("clientId", "web", "username", "u", "redirectUri", "http://evil/"));
    assertEquals(400, badRedirect.status());
    HttpResponse badScope =
        browser.admin(
            "/__admin/tokens", Map.of("clientId", "web", "username", "u", "scope", "nonsense"));
    assertEquals(400, badScope.status());
    HttpResponse notJson =
        browser.post("/__admin/tokens", "application/json", "[1", "x-admin-token", ADMIN_TOKEN);
    assertEquals(400, notJson.status());
    HttpResponse notObject =
        browser.post("/__admin/tokens", "application/json", "[1]", "x-admin-token", ADMIN_TOKEN);
    assertEquals(400, notObject.status());
  }

  @Test
  void signsAUserInThroughTheAdminApiAndReportsState() {
    IdpBrowser browser = IdpBrowser.demo();
    HttpResponse session =
        browser.admin("/__admin/session", Map.of("username", "alice@example.com"));
    assertEquals(200, session.status());
    Map<String, Object> body = Json.parseObject(session.body());
    assertEquals(DevIdentityProvider.SESSION_COOKIE, body.get("cookie"));
    assertEquals(302, browser.get(authorizePath("dev-client")).status());
    assertEquals(400, browser.admin("/__admin/session", Map.of("username", "nobody")).status());

    Map<String, Object> state =
        Json.parseObject(browser.get("/__admin/state", "x-admin-token", ADMIN_TOKEN).body());
    assertEquals(ORIGIN, state.get("issuer"));
    assertEquals(1, ((List<?>) state.get("users")).size());
    assertEquals(2, ((List<?>) state.get("clients")).size());

    assertEquals(200, browser.admin("/__admin/reset", null).status());
    assertEquals(200, browser.get(authorizePath("dev-client")).status());
  }

  @Test
  void asksForConsentAndHonorsTheDecision() throws Exception {
    IdpBrowser browser = IdpBrowser.of(config("{\"consent\": \"prompt\"}"));
    browser.admin("/__admin/session", Map.of("username", "alice@example.com"));
    HttpResponse consent = browser.get(authorizePath("dev-client"));
    assertEquals(200, consent.status());
    assertTrue(consent.bodyText().contains("openid profile email"));
    HttpResponse approved =
        browser.form(
            "/consent",
            "return_to",
            hidden(consent, "return_to"),
            "form_token",
            hidden(consent, "form_token"),
            "decision",
            "approve");
    assertEquals(303, approved.status());
    HttpResponse code = browser.get(location(approved));
    assertNotNull(param(location(code), "code"));

    HttpResponse again = browser.get(authorizePath("dev-client"));
    HttpResponse denied =
        browser.form(
            "/consent",
            "return_to",
            hidden(again, "return_to"),
            "form_token",
            hidden(again, "form_token"),
            "decision",
            "deny");
    assertEquals("access_denied", param(location(browser.get(location(denied))), "error"));
  }

  @Test
  void expiresAConsentDecisionAfterTwoMinutes() throws Exception {
    ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
    IdpBrowser browser = IdpBrowser.of(config("{\"consent\": \"prompt\"}"), clock);
    browser.admin("/__admin/session", Map.of("username", "alice@example.com"));
    HttpResponse consent = browser.get(authorizePath("dev-client"));
    HttpResponse approved =
        browser.form(
            "/consent",
            "return_to",
            hidden(consent, "return_to"),
            "form_token",
            hidden(consent, "form_token"),
            "decision",
            "approve");
    clock.advance(Duration.ofMinutes(3));
    assertEquals(200, browser.get(location(approved)).status());
  }

  @Test
  void refusesConsentPostsNotIssuedForTheRequest() throws Exception {
    IdpBrowser browser = IdpBrowser.of(config("{\"consent\": \"prompt\"}"));
    HttpResponse signedOut = browser.form("/consent", "return_to", "/authorize?client_id=x");
    assertEquals(303, signedOut.status());
    assertEquals("/login", location(signedOut));
    browser.admin("/__admin/session", Map.of("username", "alice@example.com"));
    HttpResponse consent = browser.get(authorizePath("dev-client"));
    HttpResponse wrongPage =
        browser.form("/consent", "return_to", "/somewhere", "decision", "approve");
    assertEquals(400, wrongPage.status());
    HttpResponse noToken =
        browser.form("/consent", "return_to", hidden(consent, "return_to"), "decision", "approve");
    assertEquals(403, noToken.status());
    HttpResponse otherRequest =
        browser.form(
            "/consent",
            "return_to",
            authorizePath("dev-client", "extra", "1"),
            "form_token",
            hidden(consent, "form_token"),
            "decision",
            "approve");
    assertEquals(403, otherRequest.status());
    HttpResponse loginToken = browser.get("/login?return_to=/");
    HttpResponse wrongPurpose =
        browser.form(
            "/consent",
            "return_to",
            hidden(consent, "return_to"),
            "form_token",
            hidden(loginToken, "form_token"),
            "decision",
            "approve");
    assertEquals(403, wrongPurpose.status());
  }

  @Test
  void grantsConsentAutomaticallyForPromptConsent() {
    IdpBrowser browser = IdpBrowser.demo();
    String callback = browser.code("dev-client", "prompt", "consent");
    assertNotNull(param(callback, "code"));
  }

  @Test
  void endsTheSessionAndRedirectsOnlyToRegisteredUris() {
    IdpBrowser browser = IdpBrowser.demo();
    browser.code("dev-client");
    HttpResponse ended =
        browser.get(
            "/end_session?"
                + IdpBrowser.encode(
                    "client_id",
                    "dev-client",
                    "post_logout_redirect_uri",
                    REDIRECT,
                    "state",
                    "s1"));
    assertEquals(303, ended.status());
    assertEquals("s1", param(location(ended), "state"));
    assertNull(browser.cookies.get(DevIdentityProvider.SESSION_COOKIE));
    assertEquals(200, browser.get(authorizePath("dev-client")).status());

    browser.code("dev-client");
    HttpResponse refused =
        browser.form(
            "/logout",
            "client_id",
            "dev-client",
            "post_logout_redirect_uri",
            "http://evil.example/");
    assertEquals(400, refused.status());
    assertTrue(refused.bodyText().contains("Invalid logout request"));

    HttpResponse plain = browser.get("/logout");
    assertEquals(200, plain.status());
    assertTrue(plain.bodyText().contains("Signed out"));
  }

  @Test
  void answersCorsForConfiguredOriginsOnly() throws Exception {
    IdpBrowser browser = IdpBrowser.of(config("{\"corsOrigins\": [\"https://app.example\"]}"));
    HttpResponse preflight =
        browser.send(
            HttpRequest.builder("OPTIONS", URI.create(ORIGIN + "/token"))
                .header("origin", "http://localhost:3000")
                .header("access-control-request-method", "POST"));
    assertEquals(204, preflight.status());
    assertEquals(
        "http://localhost:3000",
        preflight.headers().first("access-control-allow-origin").orElse(null));
    HttpResponse refusedPreflight =
        browser.send(
            HttpRequest.builder("OPTIONS", URI.create(ORIGIN + "/token"))
                .header("origin", "https://evil.example")
                .header("access-control-request-method", "POST"));
    assertTrue(refusedPreflight.headers().first("access-control-allow-origin").isEmpty());

    HttpResponse jwks = browser.get("/jwks", "origin", "https://app.example");
    assertEquals(
        "https://app.example", jwks.headers().first("access-control-allow-origin").orElse(null));
    assertTrue(jwks.headers().all("vary").contains("Origin"));
    HttpResponse other = browser.get("/jwks", "origin", "https://evil.example");
    assertTrue(other.headers().first("access-control-allow-origin").isEmpty());
    HttpResponse login = browser.get("/login?return_to=/", "origin", "https://app.example");
    assertTrue(login.headers().first("access-control-allow-origin").isEmpty());
  }

  @Test
  void issuesJwtAccessTokensForTheClientsAudience() throws Exception {
    IdpBrowser browser =
        IdpBrowser.of(
            config(
                "{\"users\": [{\"username\": \"alice@example.com\", \"password\": \"password\"}],"
                    + " \"clients\": [{\"id\": \"api\", \"secret\": \"s\","
                    + " \"accessTokenFormat\": \"jwt\", \"audience\": \"https://api.example\","
                    + " \"redirectUris\": [\"http://localhost:3000/callback\"],"
                    + " \"grants\": [\"authorization_code\", \"refresh_token\", \"client_credentials\"]},"
                    + " {\"id\": \"plain\", \"secret\": \"s\", \"accessTokenFormat\": \"jwt\","
                    + " \"grants\": [\"client_credentials\"]}]}"));
    Map<String, Object> tokens = browser.exchange("api", "s", param(browser.code("api"), "code"));
    assertEquals("https://api.example", jwtPayload((String) tokens.get("access_token")).get("aud"));
    HttpResponse credentials =
        browser.form(
            "/token",
            "grant_type",
            "client_credentials",
            "client_id",
            "plain",
            "client_secret",
            "s");
    Map<String, Object> plain = Json.parseObject(credentials.body());
    assertEquals("plain", jwtPayload((String) plain.get("access_token")).get("aud"));
  }

  @Test
  void issuesPasswordGrantTokensWhenEnabled() throws Exception {
    IdpBrowser browser =
        IdpBrowser.of(
            config(
                "{\"grants\": {\"password\": true}, \"users\": [{\"username\": \"u\","
                    + " \"password\": \"p\"}], \"clients\": [{\"id\": \"cli\", \"secret\": \"s\","
                    + " \"grants\": [\"password\", \"refresh_token\"]}]}"));
    HttpResponse token =
        browser.form(
            "/token",
            "grant_type",
            "password",
            "username",
            "u",
            "password",
            "p",
            "client_id",
            "cli",
            "client_secret",
            "s");
    assertEquals(200, token.status(), token.bodyText());
    assertNotNull(Json.parseObject(token.body()).get("refresh_token"));
  }

  @Test
  void refusesToStartWhenAClientNeedsAnAlgorithmWithoutAKey() throws Exception {
    IdpConfig rs256 =
        config(
            "{\"clients\": [{\"id\": \"c\", \"redirectUris\": [\"http://localhost/cb\"],"
                + " \"idTokenSignedResponseAlg\": \"RS256\"}]}");
    IllegalStateException failure =
        assertThrows(IllegalStateException.class, () -> IdpBrowser.of(rs256));
    assertTrue(failure.getCause().getMessage().contains("RS256"), failure.getCause().getMessage());
    IdpConfig jwt =
        config(
            "{\"clients\": [{\"id\": \"c\", \"grants\": [\"client_credentials\"], \"secret\": \"s\","
                + " \"accessTokenFormat\": \"jwt\", \"accessTokenSignedResponseAlg\": \"RS256\"}]}");
    assertThrows(IllegalStateException.class, () -> IdpBrowser.of(jwt));

    IdpBrowser signed =
        new IdpBrowser(
            IdpBrowser.provider(
                rs256,
                java.time.Clock.systemUTC(),
                true,
                Set.of("localhost:9400"),
                List.of(
                    SigningKey.generate(SigningAlgorithm.ES256),
                    SigningKey.generate(SigningAlgorithm.RS256))));
    assertEquals(2, ((List<?>) Json.parseObject(signed.get("/jwks").body()).get("keys")).size());
  }

  @Test
  void readsCookiesAndBuildsThem() {
    HttpRequest request =
        HttpRequest.builder("GET", URI.create(ORIGIN + "/"))
            .header("cookie", "a=1; dev_idp_session=abc; b")
            .build();
    assertEquals("abc", DevIdentityProvider.readCookie(request, "dev_idp_session"));
    assertNull(DevIdentityProvider.readCookie(request, "missing"));
    assertNull(DevIdentityProvider.readCookie(HttpRequest.get(URI.create(ORIGIN)), "a"));
    assertTrue(DevIdentityProvider.cookie("n", "v", 5L).contains("Max-Age=5"));
    assertFalse(DevIdentityProvider.cookie("n", "v", null).contains("Max-Age"));
  }

  @Test
  void mapsClaimsToScopes() {
    Map<String, Object> claims =
        DevIdentityProvider.claimsForScope(
            Map.of("name", "A", "email", "a@x", "custom", 1, "phone_number", "1"),
            com.udibo.oauth2.Scope.parse("openid email"));
    assertEquals("a@x", claims.get("email"));
    assertEquals(1, claims.get("custom"));
    assertNull(claims.get("name"));
    assertNull(claims.get("phone_number"));
  }
}
