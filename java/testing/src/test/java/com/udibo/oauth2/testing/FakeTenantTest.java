package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class FakeTenantTest {
  private static final String ISSUER = "https://tenant.test";
  private static final String APP = "app";
  private static final Secret APP_SECRET = Secret.of("app-secret");
  private static final String PARTNER = "partner";
  private static final Secret PARTNER_SECRET = Secret.of("partner-secret");
  private static final String REPORTER = "reporter";
  private static final Secret REPORTER_SECRET = Secret.of("reporter-secret");
  private static final String JWT_REPORTER = "jwt-reporter";
  private static final Secret JWT_REPORTER_SECRET = Secret.of("jwt-reporter-secret");
  private static final String ORGANIZATIONS_READ = "identity:organizations:read";
  private static final String ORGANIZATIONS_WRITE = "identity:organizations:write";
  private static final String MCP = "https://mcp.test/mcp";
  private static final String REDIRECT = "https://app.test/auth/callback";

  record Reply(int status, @Nullable Object body, HttpResponse response) {
    Map<String, @Nullable Object> map() {
      return asMap(body);
    }

    List<?> list() {
      return (List<?>) java.util.Objects.requireNonNull(body);
    }
  }

  /** A browser's cookie jar for the tenant's login-session cookie. */
  static final class Browser {
    @Nullable String cookie;
  }

  @SuppressWarnings("unchecked")
  static Map<String, @Nullable Object> asMap(@Nullable Object value) {
    return (Map<String, @Nullable Object>) java.util.Objects.requireNonNull(value);
  }

  static String basic(String id, Secret secret) {
    String pair =
        URLEncoder.encode(id, StandardCharsets.UTF_8)
            + ":"
            + URLEncoder.encode(secret.expose(), StandardCharsets.UTF_8);
    return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
  }

  static String form(Map<String, String> fields) {
    List<String> pairs = new ArrayList<>();
    fields.forEach((k, v) ->
        pairs.add(
            URLEncoder.encode(k, StandardCharsets.UTF_8)
                + "="
                + URLEncoder.encode(v, StandardCharsets.UTF_8)));
    return String.join("&", pairs);
  }

  static Reply reply(HttpResponse response) {
    String text = response.bodyText();
    return new Reply(response.status(), text.isEmpty() ? null : Json.parse(text), response);
  }

  static Map<String, String> params(String... namesAndValues) {
    Map<String, String> map = new LinkedHashMap<>();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      map.put(namesAndValues[i], namesAndValues[i + 1]);
    }
    return map;
  }

  /** Talks to one tenant in-process. */
  static final class Http {
    final FakeTenant tenant;

    Http(FakeTenant tenant) {
      this.tenant = tenant;
    }

    URI url(String path) {
      return URI.create(tenant.issuer() + path);
    }

    HttpResponse get(String path) throws InterruptedException {
      return tenant.handle(HttpRequest.get(url(path)));
    }

    Reply post(String path, @Nullable String authorization, Map<String, String> fields)
        throws InterruptedException {
      HttpRequest.Builder request =
          HttpRequest.builder("POST", url(path))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .body(form(fields));
      if (authorization != null) {
        request.header("Authorization", authorization);
      }
      return reply(tenant.handle(request.build()));
    }

    Reply call(Secret accessToken, String method, String path) throws InterruptedException {
      return call(accessToken, method, path, null);
    }

    Reply call(Secret accessToken, String method, String path, @Nullable Object body)
        throws InterruptedException {
      HttpRequest.Builder request =
          HttpRequest.builder(method, url(path))
              .header("Authorization", "Bearer " + accessToken.expose());
      if (body != null) {
        request.header("Content-Type", "application/json").body(Json.write(body));
      }
      return reply(tenant.handle(request.build()));
    }

    Reply raw(Secret accessToken, String method, String path, String body)
        throws InterruptedException {
      return reply(
          tenant.handle(
              HttpRequest.builder(method, url(path))
                  .header("Authorization", "Bearer " + accessToken.expose())
                  .header("Content-Type", "application/json")
                  .body(body)
                  .build()));
    }

    String authorizeUrl(String clientId, String scope, Secret verifier, String... extra) {
      Map<String, String> query =
          params(
              "response_type",
              "code",
              "client_id",
              clientId,
              "redirect_uri",
              REDIRECT,
              "scope",
              scope,
              "state",
              "s",
              "code_challenge",
              Pkce.codeChallenge(verifier),
              "code_challenge_method",
              "S256");
      query.putAll(params(extra));
      return tenant.issuer() + "/api/oauth2/authorize?" + form(query);
    }

    HttpResponse authorizeResponse(String url, @Nullable Browser browser)
        throws InterruptedException {
      HttpRequest.Builder request = HttpRequest.builder("GET", URI.create(url));
      if (browser != null && browser.cookie != null) {
        request.header("Cookie", browser.cookie);
      }
      HttpResponse response = tenant.handle(request.build());
      Optional<String> setCookie = response.headers().first("Set-Cookie");
      if (browser != null && setCookie.isPresent()) {
        browser.cookie = setCookie.get().split(";", -1)[0];
      }
      return response;
    }

    Map<String, @Nullable Object> tokens(
        String clientId, Secret secret, String scope, @Nullable Browser browser, String... extra)
        throws InterruptedException {
      Secret verifier = Pkce.generateCodeVerifier();
      HttpResponse redirect =
          authorizeResponse(authorizeUrl(clientId, scope, verifier, extra), browser);
      String code = codeOf(redirect);
      assertNotNull(code, "authorize answered " + redirect.status() + " without a code");
      Reply token =
          post(
              "/api/oauth2/token",
              basic(clientId, secret),
              params(
                  "grant_type",
                  "authorization_code",
                  "code",
                  code,
                  "redirect_uri",
                  REDIRECT,
                  "code_verifier",
                  verifier.expose()));
      assertEquals(200, token.status(), String.valueOf(token.body()));
      return token.map();
    }

    Reply machineToken(String scope, String clientId, Secret secret) throws InterruptedException {
      return post(
          "/api/oauth2/token",
          basic(clientId, secret),
          params("grant_type", "client_credentials", "scope", scope));
    }
  }

  static @Nullable String codeOf(HttpResponse redirect) {
    Optional<String> location = redirect.headers().first("Location");
    if (location.isEmpty()) {
      return null;
    }
    String query = URI.create(location.get()).getRawQuery();
    return query == null ? null : Form.parse(query).first("code");
  }

  static Secret access(Map<String, @Nullable Object> tokens) {
    return Secret.of((String) java.util.Objects.requireNonNull(tokens.get("access_token")));
  }

  static Map<String, @Nullable Object> payload(Secret jwt) {
    String part = jwt.expose().split("\\.", -1)[1];
    return asMap(Json.parse(Base64.getUrlDecoder().decode(part)));
  }

  @Nested
  class Protocol {
    FakeTenant tenant;
    Http http;

    @BeforeEach
    void seed() {
      tenant = FakeTenant.builder(ISSUER + "/ignored-path").build();
      http = new Http(tenant);
      tenant.addClient(
          FakeTenantClient.builder(APP).secret(APP_SECRET).redirectUris(REDIRECT).build());
      tenant.addClient(
          FakeTenantClient.builder("mcp-client")
              .redirectUris("https://mcp.test/callback")
              .accessTokenFormat(AccessTokenFormat.JWT)
              .audience(MCP)
              .build());
      tenant.addClient(
          FakeTenantClient.builder(REPORTER)
              .secret(REPORTER_SECRET)
              .grants(GrantType.Standard.CLIENT_CREDENTIALS)
              .scopes(List.of(ORGANIZATIONS_READ, ORGANIZATIONS_WRITE, "identity:users:read"))
              .machinePermissions(FakeTenantMachinePermission.RESOURCE_GRANTS_READ)
              .build());
      tenant.addClient(
          FakeTenantClient.builder(JWT_REPORTER)
              .secret(JWT_REPORTER_SECRET)
              .grants(GrantType.Standard.CLIENT_CREDENTIALS)
              .scopes(List.of(ORGANIZATIONS_READ))
              .accessTokenFormat(AccessTokenFormat.JWT)
              .audience(MCP)
              .build());
      tenant.addUser(
          FakeTenantUser.builder("ada", "ada")
              .name("Ada Lovelace")
              .email("ada@example.com")
              .permissions(List.of("documents:read"))
              .build());
      tenant.addUser(FakeTenantUser.builder("bob", "bob").build());
      tenant.addOrganization(FakeTenantOrganization.of("org-acme", "acme"));
      tenant.addOrganization(FakeTenantOrganization.of("org-globex", "globex"));
      tenant.addMember(
          "org-acme", "ada", new FakeTenantMembership(List.of("editor"), List.of("notes:write")));
      tenant.addMember(
          "org-globex", "ada", new FakeTenantMembership(List.of(), List.of("notes:delete")));
      tenant.addMember("org-acme", "bob");
      tenant.registerResourceType("document");
      tenant.grant(
          FakeTenantGrant.of(
              "document", "doc-1", FakeTenantSubject.user("bob"), List.of("documents:read")));
      tenant.grant(
          FakeTenantGrant.of(
              "document",
              "doc-2",
              FakeTenantSubject.organization("org-acme"),
              List.of("documents:write")));
    }

    Map<String, @Nullable Object> signIn(String userId, @Nullable String organizationId)
        throws InterruptedException {
      tenant.signInAs(userId, FakeTenantSignIn.in(organizationId));
      return http.tokens(APP, APP_SECRET, "openid profile email offline_access", null);
    }

    Map<String, @Nullable Object> introspect(Secret accessToken) throws InterruptedException {
      return http.post(
              "/api/oauth2/introspect",
              basic(APP, APP_SECRET),
              params("token", accessToken.expose()))
          .map();
    }

    List<Map<String, @Nullable Object>> grantsOn(String id) throws InterruptedException {
      Reply token = http.machineToken(ORGANIZATIONS_READ, REPORTER, REPORTER_SECRET);
      Reply listed =
          http.call(access(token.map()), "GET", "/api/resource-grants?type=document&id=" + id);
      assertEquals(200, listed.status(), String.valueOf(listed.body()));
      List<Map<String, @Nullable Object>> grants = new ArrayList<>();
      for (Object grant : (List<?>) java.util.Objects.requireNonNull(listed.map().get("grants"))) {
        grants.add(asMap(grant));
      }
      return grants;
    }

    @Test
    void refusesToRegisterAMachineClientThatStatesNoScopeAllowlist() {
      IllegalArgumentException thrown =
          assertThrows(
              IllegalArgumentException.class,
              () ->
                  tenant.addClient(
                      FakeTenantClient.builder("unbounded")
                          .secret(Secret.of("unbounded-secret"))
                          .grants(GrantType.Standard.CLIENT_CREDENTIALS)
                          .build()));
      assertTrue(String.valueOf(thrown.getMessage()).contains("scopes"));
    }

    @Test
    void refusesDuplicateRegistrations() {
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.addClient(FakeTenantClient.builder(APP).build()));
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.addUser(FakeTenantUser.builder("ada", "other").build()));
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.addUser(FakeTenantUser.builder("other", "ada").build()));
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.addOrganization(FakeTenantOrganization.of("org-acme", "x")));
      assertThrows(IllegalArgumentException.class, () -> tenant.addMember("nowhere", "ada"));
    }

    @Test
    void issuesAMachineTokenTheAllowlistedScopesItsVocabularyHasAndNoneItLacks()
        throws InterruptedException {
      Reply both =
          http.machineToken(
              ORGANIZATIONS_READ + " " + ORGANIZATIONS_WRITE, REPORTER, REPORTER_SECRET);
      assertEquals(200, both.status(), String.valueOf(both.body()));
      assertEquals(ORGANIZATIONS_READ + " " + ORGANIZATIONS_WRITE, both.map().get("scope"));
      Reply outside = http.machineToken("identity:users:read", REPORTER, REPORTER_SECRET);
      assertEquals(400, outside.status());
      assertEquals("invalid_scope", outside.map().get("error"));
    }

    @Test
    void mintsAJwtNamingTheClientAsItsSubjectForAMachineClientThatOptedIn()
        throws InterruptedException {
      Reply issued = http.machineToken(ORGANIZATIONS_READ, JWT_REPORTER, JWT_REPORTER_SECRET);
      assertEquals(200, issued.status(), String.valueOf(issued.body()));
      Secret accessToken = access(issued.map());
      assertTrue(verifies(accessToken), "the machine JWT did not verify against the JWKS");
      Map<String, @Nullable Object> claims = payload(accessToken);
      assertEquals(JWT_REPORTER, claims.get("sub"));
      assertEquals(JWT_REPORTER, claims.get("client_id"));
      assertEquals(ORGANIZATIONS_READ, claims.get("scope"));
      assertFalse(claims.containsKey("permissions"), "a machine token holds no permissions");
      assertFalse(claims.containsKey("username"), "a machine token names no person");
    }

    boolean verifies(Secret jwt) throws InterruptedException {
      Map<String, @Nullable Object> jwks = reply(http.get("/api/oauth2/jwks")).map();
      for (Object key : (List<?>) java.util.Objects.requireNonNull(jwks.get("keys"))) {
        if (SigningKey.verifyJwt(jwt.expose(), asMap(key)).isPresent()) {
          return true;
        }
      }
      return false;
    }

    @Test
    void refusesAMachineTokenAnOidcScopeEvenWhenItsAllowlistNamesOne() throws InterruptedException {
      tenant.addClient(
          FakeTenantClient.builder("oidc-listed")
              .secret(Secret.of("oidc-listed-secret"))
              .grants(GrantType.Standard.CLIENT_CREDENTIALS)
              .scopes(List.of(ORGANIZATIONS_READ, "openid"))
              .build());
      Reply refused = http.machineToken("openid", "oidc-listed", Secret.of("oidc-listed-secret"));
      assertEquals(400, refused.status(), String.valueOf(refused.body()));
      assertEquals("invalid_scope", refused.map().get("error"));
    }

    @Test
    void refusesClientCredentialsToAPublicClientAsAFailedAuthentication()
        throws InterruptedException {
      tenant.addClient(
          FakeTenantClient.builder("public-interactive")
              .redirectUris("https://public.test/callback")
              .build());
      Reply response =
          http.post(
              "/api/oauth2/token",
              null,
              params(
                  "grant_type", "client_credentials",
                  "client_id", "public-interactive",
                  "scope", ORGANIZATIONS_READ));
      assertEquals(401, response.status(), String.valueOf(response.body()));
      assertEquals("invalid_client", response.map().get("error"));
    }

    @Test
    void refusesAPublicClientIntrospectingEvenItsOwnToken() throws InterruptedException {
      tenant.addClient(
          FakeTenantClient.builder("public-app")
              .redirectUris("https://public.test/callback")
              .build());
      Secret accessToken = tenant.issueAccessToken(FakeTenantTokenRequest.of("public-app", "ada"));
      Reply response =
          http.post(
              "/api/oauth2/introspect",
              null,
              params("client_id", "public-app", "token", accessToken.expose()));
      assertEquals(401, response.status());
      assertEquals("invalid_client", response.map().get("error"));
    }

    @Test
    void listsTheGrantsOnOneResourceInRoleNameOrderComparedByLocale() throws InterruptedException {
      tenant.defineOrganizationRole(
          FakeTenantOrganizationRole.of("zeta-reviewer").withName("Zeta"));
      tenant.defineOrganizationRole(
          FakeTenantOrganizationRole.of("alpha-reader").withName("alpha"));
      tenant.grant(
          FakeTenantGrant.of(
                  "document",
                  "doc-ordered",
                  FakeTenantSubject.user("ada"),
                  List.of("documents:comment"))
              .withRole("zeta-reviewer"));
      tenant.grant(
          FakeTenantGrant.of(
                  "document",
                  "doc-ordered",
                  FakeTenantSubject.user("bob"),
                  List.of("documents:read"))
              .withRole("alpha-reader"));
      assertEquals(
          List.of("alpha", "Zeta"),
          grantsOn("doc-ordered").stream().map(g -> g.get("roleName")).toList());
    }

    @Test
    void listsAGrantOfABuiltInTierAsOneWithNoRoleId() throws InterruptedException {
      tenant.grant(
          FakeTenantGrant.of(
                  "document", "doc-5", FakeTenantSubject.user("bob"), List.of("documents:read"))
              .withRole("member"));
      Map<String, @Nullable Object> held = grantsOn("doc-5").get(0);
      assertEquals("member", held.get("builtInRole"));
      assertNull(held.get("roleId"));
      assertEquals("member", held.get("roleSlug"));
      assertEquals("Member", held.get("roleName"));
      assertEquals("bob", held.get("subjectName"));
      assertEquals(true, held.get("subjectActive"));
    }

    @Test
    void listsAGrantUnderTheRoleItNamesOrUnderASlugBuiltFromItsPermissions()
        throws InterruptedException {
      tenant.defineOrganizationRole(FakeTenantOrganizationRole.of("reviewer").withName("Reviewer"));
      for (String id : List.of("doc-3", "doc-4")) {
        tenant.grant(
            FakeTenantGrant.of(
                    "document",
                    id,
                    FakeTenantSubject.user("bob"),
                    List.of("documents:read", "documents:comment"))
                .withRole("reviewer"));
      }
      Map<String, @Nullable Object> derived = grantsOn("doc-1").get(0);
      assertEquals("documents-read", derived.get("roleSlug"));
      assertEquals("documents-read", derived.get("roleName"));
      Map<String, @Nullable Object> named = grantsOn("doc-3").get(0);
      assertEquals("reviewer", named.get("roleSlug"));
      assertEquals("Reviewer", named.get("roleName"));
      assertEquals(named.get("roleId"), grantsOn("doc-4").get(0).get("roleId"));
      assertNotEquals(derived.get("roleId"), named.get("roleId"));
      Map<String, @Nullable Object> organization = grantsOn("doc-2").get(0);
      assertEquals("organization", organization.get("subjectType"));
      assertEquals("acme", organization.get("subjectName"));
    }

    @Test
    void listsAGrantOfADefinedRoleUnderThatRolesOwnId() throws InterruptedException {
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("document-reviewer").withName("Document reviewer"));
      tenant.grant(
          FakeTenantGrant.of(
                  "document",
                  "doc-reviewed",
                  FakeTenantSubject.user("bob"),
                  List.of("documents:read"))
              .withRole("document-reviewer"));
      Map<String, @Nullable Object> listed = grantsOn("doc-reviewed").get(0);
      assertEquals(roleId, listed.get("roleId"));
      assertEquals("Document reviewer", listed.get("roleName"));
    }

    @Test
    void refusesResourceGrantListingsItShouldNotAnswer() throws InterruptedException {
      Secret person = tenant.issueAccessToken(FakeTenantTokenRequest.of(APP, "ada"));
      Reply byPerson = http.call(person, "GET", "/api/resource-grants?type=document&id=doc-1");
      assertEquals(403, byPerson.status());
      assertEquals("user_token", byPerson.map().get("reason"));
      Secret machine =
          access(http.machineToken(ORGANIZATIONS_READ, JWT_REPORTER, JWT_REPORTER_SECRET).map());
      assertEquals(
          404, http.call(machine, "GET", "/api/resource-grants?type=document&id=doc-1").status());
      Secret reporter =
          access(http.machineToken(ORGANIZATIONS_READ, REPORTER, REPORTER_SECRET).map());
      assertEquals(400, http.call(reporter, "GET", "/api/resource-grants?type=document").status());
      Reply unknown = http.call(reporter, "GET", "/api/resource-grants?type=vault&id=v");
      assertEquals(400, unknown.status());
      assertTrue(asMap(unknown.map().get("fieldErrors")).containsKey("type"));
      assertEquals(401, http.call(Secret.of("nope"), "GET", "/api/resource-grants").status());
    }

    @Test
    void advertisesItsEndpointsOnTheIssuerItWasGiven() throws InterruptedException {
      Map<String, @Nullable Object> metadata =
          reply(http.get("/.well-known/oauth-authorization-server")).map();
      assertEquals(ISSUER, tenant.issuer());
      assertEquals(ISSUER, metadata.get("issuer"));
      assertEquals(ISSUER + "/api/oauth2/introspect", metadata.get("introspection_endpoint"));
      assertEquals(ISSUER + "/api/oauth2/jwks", metadata.get("jwks_uri"));
      assertEquals(200, http.get("/.well-known/openid-configuration").status());
      assertEquals(404, http.get("/nowhere").status());
    }

    @Test
    void addsTheOrganizationPickedAtSignInAndOnlyThatOne() throws InterruptedException {
      Map<String, @Nullable Object> claims = introspect(access(signIn("ada", "org-acme")));
      assertEquals("org-acme", claims.get("org_id"));
      assertEquals("acme", claims.get("org_slug"));
      assertEquals(List.of("editor"), claims.get("org_roles"));
      assertEquals("ada", claims.get("username"));
      assertEquals(
          new HashSet<>(List.of("documents:read", "notes:write")),
          new HashSet<>((List<?>) java.util.Objects.requireNonNull(claims.get("permissions"))));
    }

    @Test
    void picksTheOrganizationAnAuthorizationRequestNamesBySlug() throws InterruptedException {
      tenant.signInAs("ada");
      Map<String, @Nullable Object> tokens =
          http.tokens(APP, APP_SECRET, "openid", null, "organization", "globex");
      assertEquals("org-globex", introspect(access(tokens)).get("org_id"));
      tenant.signInAs("bob");
      assertEquals(
          "org-acme",
          introspect(access(http.tokens(APP, APP_SECRET, "openid", null))).get("org_id"),
          "a person in one organization signs in to it");
    }

    @Test
    void refusesAnOrganizationParameterNamingOneThePersonHasNotJoined()
        throws InterruptedException {
      tenant.signInAs("bob");
      HttpResponse response =
          http.authorizeResponse(
              http.authorizeUrl(
                  APP, "openid", Pkce.generateCodeVerifier(), "organization", "globex"),
              null);
      String location = response.headers().first("Location").orElseThrow();
      Form query = Form.parse(java.util.Objects.requireNonNull(URI.create(location).getRawQuery()));
      assertEquals("invalid_request", query.first("error"));
      assertFalse(query.has("code"));
    }

    @Test
    void issuesNoCodeWhenNobodyIsSignedIn() throws InterruptedException {
      tenant.signInAs(null);
      HttpResponse response =
          http.authorizeResponse(
              http.authorizeUrl(APP, "openid", Pkce.generateCodeVerifier()), null);
      assertNull(codeOf(response), "answered " + response.status());
      tenant.signInAs("ghost");
      assertNull(
          codeOf(
              http.authorizeResponse(
                  http.authorizeUrl(APP, "openid", Pkce.generateCodeVerifier()), null)));
    }

    @Test
    void servesUserInfoForTheSignedInPerson() throws InterruptedException {
      Secret accessToken = access(signIn("ada", "org-acme"));
      Reply response = http.call(accessToken, "GET", "/api/oauth2/userinfo");
      Map<String, @Nullable Object> claims = response.map();
      assertEquals("ada", claims.get("sub"));
      assertEquals("Ada Lovelace", claims.get("name"));
      assertEquals("ada@example.com", claims.get("email"));
      assertEquals(true, claims.get("email_verified"));
      assertEquals("org-acme", claims.get("org_id"));
      Secret machine =
          access(http.machineToken(ORGANIZATIONS_READ, REPORTER, REPORTER_SECRET).map());
      Reply refused = http.call(machine, "POST", "/api/oauth2/userinfo");
      assertEquals(401, refused.status());
      assertEquals("access_denied", refused.map().get("error"));
    }

    @Test
    void mintsJwtAccessTokensAResourceServerVerifiesAgainstItsJwks() throws InterruptedException {
      Secret accessToken =
          tenant.issueAccessToken(
              new FakeTenantTokenRequest("mcp-client", "ada", "org-acme", null));
      assertTrue(verifies(accessToken), "the JWT did not verify against the tenant's JWKS");
      Map<String, @Nullable Object> claims = payload(accessToken);
      assertEquals(MCP, claims.get("aud"));
      assertEquals(ISSUER, claims.get("iss"));
      assertEquals("ada", claims.get("username"));
      assertEquals("org-acme", claims.get("org_id"));
      assertEquals(
          new HashSet<>(List.of("documents:read", "notes:write")),
          new HashSet<>((List<?>) java.util.Objects.requireNonNull(claims.get("permissions"))));
    }

    @Test
    void refusesToMintForAClientOrPersonItDoesNotKnow() {
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.issueAccessToken(FakeTenantTokenRequest.of("nobody", "ada")));
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.issueAccessToken(FakeTenantTokenRequest.of(APP, "nobody")));
    }

    @Test
    void answersPermissionChecksOnTheOrganizationAndOnResources() throws InterruptedException {
      Secret ada = access(signIn("ada", "org-acme"));
      Reply plain =
          http.call(ada, "POST", "/api/check", Map.of("permissions", List.of("notes:write", "x")));
      assertEquals(200, plain.status());
      assertEquals("ada", plain.map().get("subject"));
      assertEquals(Map.of("type", "organization", "id", "org-acme"), plain.map().get("resource"));
      assertEquals(Map.of("notes:write", true, "x", false), plain.map().get("results"));

      Reply inGlobex =
          http.call(
              ada,
              "POST",
              "/api/check",
              Map.of(
                  "permissions",
                  "notes:delete",
                  "resource",
                  Map.of("type", "organization", "id", "org-globex")));
      assertEquals(Map.of("notes:delete", true), inGlobex.map().get("results"));

      Secret bob = tenant.issueAccessToken(FakeTenantTokenRequest.of(APP, "bob"));
      Reply onDocument =
          http.call(
              bob,
              "POST",
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("documents:write"),
                  "resource",
                  Map.of("type", "document", "id", "doc-2")));
      assertEquals(Map.of("documents:write", true), onDocument.map().get("results"));

      Reply batch =
          http.call(
              bob,
              "POST",
              "/api/check/batch",
              Map.of(
                  "permissions",
                  List.of("documents:read"),
                  "resource",
                  Map.of("type", "document", "ids", List.of("doc-1", "doc-2"))));
      assertEquals(200, batch.status());
      assertEquals(Map.of("type", "document"), batch.map().get("resource"));
      assertEquals(
          Map.of("doc-1", Map.of("documents:read", true), "doc-2", Map.of("documents:read", false)),
          batch.map().get("results"));
    }

    @Test
    void refusesMalformedPermissionChecks() throws InterruptedException {
      Secret bob = tenant.issueAccessToken(FakeTenantTokenRequest.of(APP, "bob"));
      assertEquals(400, http.call(bob, "POST", "/api/check", Map.of()).status());
      assertEquals(
          400, http.call(bob, "POST", "/api/check", Map.of("permissions", List.of(""))).status());
      assertEquals(
          400,
          http.call(
                  bob,
                  "POST",
                  "/api/check",
                  Map.of("permissions", "a", "resource", Map.of("type", "document")))
              .status());
      assertEquals(
          404,
          http.call(
                  bob,
                  "POST",
                  "/api/check",
                  Map.of("permissions", "a", "resource", Map.of("type", "organization", "id", "x")))
              .status());
      assertEquals(
          400,
          http.call(
                  bob,
                  "POST",
                  "/api/check",
                  Map.of("permissions", "a", "resource", Map.of("type", "vault", "id", "x")))
              .status());
      assertEquals(
          400,
          http.call(
                  bob,
                  "POST",
                  "/api/check/batch",
                  Map.of(
                      "permissions", "a", "resource", Map.of("type", "document", "ids", List.of())))
              .status());
      assertEquals(
          400,
          http.call(bob, "POST", "/api/check/batch", Map.of("permissions", List.of())).status());
      assertEquals(
          400,
          http.call(
                  bob,
                  "POST",
                  "/api/check/batch",
                  Map.of(
                      "permissions", "a", "resource", Map.of("type", "vault", "ids", List.of("x"))))
              .status());
      Secret machine =
          access(http.machineToken(ORGANIZATIONS_READ, REPORTER, REPORTER_SECRET).map());
      Reply refused = http.call(machine, "POST", "/api/check", Map.of("permissions", List.of("a")));
      assertEquals(403, refused.status());
      assertEquals("machine_token", refused.map().get("reason"));
      assertEquals(403, http.call(machine, "POST", "/api/check/batch", Map.of()).status());
      assertEquals(
          401, http.call(Secret.of("nope"), "POST", "/api/check/batch", Map.of()).status());
      assertEquals(401, http.call(Secret.of("nope"), "GET", "/api/memberships").status());
      assertEquals(403, http.call(machine, "GET", "/api/memberships").status());
      assertEquals(403, http.call(machine, "GET", "/api/organizations").status());
    }

    @Test
    void refusesOrganizationIdOutsideTheRefreshTokenGrant() throws InterruptedException {
      Reply refused =
          http.post(
              "/api/oauth2/token",
              basic(APP, APP_SECRET),
              params("grant_type", "authorization_code", "organization_id", "org-acme"));
      assertEquals(400, refused.status());
      assertEquals("invalid_request", refused.map().get("error"));
      assertEquals("no-store", refused.response().headers().first("Cache-Control").orElse(null));
    }

    @Test
    void servesItsTransportOnlyForItsOwnOrigin() throws Exception {
      HttpLimits limits =
          new HttpLimits(Duration.ofSeconds(5), HttpLimits.DEFAULT_MAX_RESPONSE_BYTES);
      HttpResponse metadata =
          tenant
              .transport()
              .send(
                  HttpRequest.get(URI.create(ISSUER + "/.well-known/oauth-authorization-server")),
                  limits);
      assertEquals(200, metadata.status());
      assertThrows(
          IllegalStateException.class,
          () ->
              tenant.transport().send(HttpRequest.get(URI.create("https://other.test/")), limits));
      HttpTransportException tooLarge =
          assertThrows(
              HttpTransportException.class,
              () ->
                  tenant
                      .transport()
                      .send(
                          HttpRequest.get(
                              URI.create(ISSUER + "/.well-known/oauth-authorization-server")),
                          new HttpLimits(Duration.ofSeconds(5), 10)));
      assertEquals(HttpTransportException.Kind.RESPONSE_TOO_LARGE, tooLarge.kind());
      assertTrue(tenant.toString().contains(ISSUER));
    }
  }

  @Nested
  class OrganizationAndAccountApis {
    ManualClock clock;
    FakeTenant tenant;
    Http http;

    @BeforeEach
    void seed() {
      clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
      tenant = FakeTenant.builder(ISSUER).clock(clock).build();
      http = new Http(tenant);
      tenant.addClient(
          FakeTenantClient.builder(APP).secret(APP_SECRET).redirectUris(REDIRECT).build());
      tenant.addClient(
          FakeTenantClient.builder(PARTNER)
              .secret(PARTNER_SECRET)
              .redirectUris(REDIRECT)
              .type(FakeTenantClient.Type.THIRD_PARTY)
              .build());
    }

    String addPerson() {
      return addPerson(b -> {});
    }

    String addPerson(java.util.function.Consumer<FakeTenantUser.Builder> fields) {
      String id = UUID.randomUUID().toString();
      FakeTenantUser.Builder builder = FakeTenantUser.builder(id, id).email(id + "@example.com");
      fields.accept(builder);
      tenant.addUser(builder.build());
      return id;
    }

    Secret mint(String userId) {
      return mint(userId, null);
    }

    Secret mint(String userId, @Nullable String organizationId) {
      return tenant.issueAccessToken(new FakeTenantTokenRequest(APP, userId, organizationId, null));
    }

    Secret authorize() throws InterruptedException {
      return authorize(APP, APP_SECRET, null);
    }

    Secret authorize(String clientId, Secret secret, @Nullable Browser browser)
        throws InterruptedException {
      return access(authorizeTokens(clientId, secret, browser));
    }

    Map<String, @Nullable Object> authorizeTokens(
        String clientId, Secret secret, @Nullable Browser browser) throws InterruptedException {
      return http.tokens(clientId, secret, "openid offline_access", browser);
    }

    String createOrganization(Secret accessToken, String name) throws InterruptedException {
      Reply created =
          http.call(
              accessToken,
              "POST",
              "/api/organizations",
              Map.of(
                  "name",
                  name,
                  "slug",
                  name.toLowerCase(java.util.Locale.ROOT) + "-" + UUID.randomUUID()));
      assertEquals(201, created.status(), String.valueOf(created.body()));
      return (String) java.util.Objects.requireNonNull(created.map().get("id"));
    }

    List<Map<String, @Nullable Object>> sessionsOf(Secret accessToken) throws InterruptedException {
      Reply reply = http.call(accessToken, "GET", "/api/account/sessions");
      assertEquals(200, reply.status(), String.valueOf(reply.body()));
      List<Map<String, @Nullable Object>> sessions = new ArrayList<>();
      for (Object session :
          (List<?>) java.util.Objects.requireNonNull(reply.map().get("sessions"))) {
        sessions.add(asMap(session));
      }
      return sessions;
    }

    @Nullable Object currentOf(Secret accessToken) throws InterruptedException {
      for (Map<String, @Nullable Object> session : sessionsOf(accessToken)) {
        if (Boolean.TRUE.equals(session.get("current"))) {
          return session.get("id");
        }
      }
      return null;
    }

    int status(Secret accessToken) throws InterruptedException {
      return http.call(accessToken, "GET", "/api/account").status();
    }

    void revoke(Secret token, String clientId, Secret secret) throws InterruptedException {
      assertEquals(
          200,
          http.post("/api/oauth2/revoke", basic(clientId, secret), params("token", token.expose()))
              .status());
    }

    boolean permitted(Secret accessToken, String permission) throws InterruptedException {
      Reply reply =
          http.call(accessToken, "POST", "/api/check", Map.of("permissions", List.of(permission)));
      assertEquals(200, reply.status());
      return Boolean.TRUE.equals(asMap(reply.map().get("results")).get(permission));
    }

    void grantAppRole(Secret managerToken, String organizationId, String userId, String roleId)
        throws InterruptedException {
      Reply granted =
          http.call(
              managerToken,
              "POST",
              "/api/organizations/" + organizationId + "/members/" + userId + "/roles",
              Map.of("roleId", roleId));
      assertEquals(201, granted.status(), String.valueOf(granted.body()));
    }

    Map<String, @Nullable Object> invite(
        Secret ownerToken, String organizationId, String email, String role)
        throws InterruptedException {
      Reply offered =
          http.call(
              ownerToken,
              "POST",
              "/api/organizations/" + organizationId + "/invitations",
              Map.of("email", email, "role", role));
      assertEquals(201, offered.status(), String.valueOf(offered.body()));
      return offered.map();
    }

    @Test
    void givesAMembershipSeededWithoutRolesTheMemberTier() throws InterruptedException {
      String person = addPerson();
      String organizationId = UUID.randomUUID().toString();
      tenant.addOrganization(FakeTenantOrganization.of(organizationId, "o-" + person));
      Secret token = mint(person);
      for (FakeTenantMembership membership :
          List.of(FakeTenantMembership.member(), new FakeTenantMembership(List.of(), List.of()))) {
        tenant.addMember(organizationId, person, membership);
        Reply reply = http.call(token, "GET", "/api/memberships");
        List<?> memberships =
            (List<?>) java.util.Objects.requireNonNull(reply.map().get("memberships"));
        assertEquals(1, memberships.size());
        assertEquals(List.of("member"), asMap(memberships.get(0)).get("roles"));
        assertEquals("o-" + person, asMap(memberships.get(0)).get("name"));
      }
    }

    @Test
    void startsALoginSessionForEverySignIn() throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person);
      Secret first = authorize(APP, APP_SECRET, new Browser());
      Secret second = authorize(APP, APP_SECRET, new Browser());
      Secret third = authorize();
      assertEquals(3, sessionsOf(third).size());
      HashSet<Object> currents = new HashSet<>();
      for (Secret token : List.of(first, second, third)) {
        assertEquals(200, status(token), "a sign-in in another browser revoked this one's");
        currents.add(java.util.Objects.requireNonNull(currentOf(token)));
      }
      assertEquals(3, currents.size());
    }

    @Test
    void continuesTheLoginSessionOfABrowserThatSendsItsCookieBack() throws InterruptedException {
      String ada = addPerson();
      String bob = addPerson();
      Browser browser = new Browser();
      tenant.signInAs(ada);
      Secret adaFirst = authorize(APP, APP_SECRET, browser);
      assertNotNull(browser.cookie, "a sign-in set no login-session cookie");
      Secret adaAgain = authorize(APP, APP_SECRET, browser);
      List<Map<String, @Nullable Object>> adaSessions = sessionsOf(adaAgain);
      assertEquals(1, adaSessions.size());
      assertEquals(401, status(adaFirst), "the browser's earlier credential stayed live");

      tenant.signInAs(bob);
      Secret asBob = authorize(APP, APP_SECRET, browser);
      assertEquals(1, sessionsOf(asBob).size());
      assertEquals(
          adaSessions.stream().map(s -> s.get("id")).toList(),
          sessionsOf(adaAgain).stream().map(s -> s.get("id")).toList());

      tenant.signInAs(ada);
      Secret adaReturns = authorize(APP, APP_SECRET, browser);
      assertEquals(2, sessionsOf(adaReturns).size());
      assertNotEquals(adaSessions.get(0).get("id"), currentOf(adaReturns));
    }

    @Test
    void startsANewLoginSessionWhenTheBrowsersSessionHasEnded() throws InterruptedException {
      String person = addPerson();
      Browser browser = new Browser();
      tenant.signInAs(person);
      Secret ended = authorize(APP, APP_SECRET, browser);
      Object endedSession = sessionsOf(ended).get(0).get("id");
      Secret elsewhere = authorize();
      assertEquals(
          204, http.call(elsewhere, "DELETE", "/api/account/sessions/" + endedSession).status());
      Secret again = authorize(APP, APP_SECRET, browser);
      List<Map<String, @Nullable Object>> listed = sessionsOf(again);
      assertEquals(2, listed.size());
      assertFalse(listed.stream().anyMatch(s -> endedSession.equals(s.get("id"))));
    }

    @Test
    void namesACookieSecureOnlyOnAnHttpsIssuer() throws InterruptedException {
      FakeTenant plain = FakeTenant.builder("http://127.0.0.1:8080").build();
      plain.addClient(
          FakeTenantClient.builder(APP).secret(APP_SECRET).redirectUris(REDIRECT).build());
      plain.addUser(FakeTenantUser.builder("ada", "ada").build());
      plain.signInAs("ada");
      Http onPlain = new Http(plain);
      HttpResponse onHttp =
          onPlain.authorizeResponse(
              onPlain.authorizeUrl(APP, "openid", Pkce.generateCodeVerifier()), null);
      tenant.signInAs(addPerson());
      HttpResponse onHttps =
          http.authorizeResponse(
              http.authorizeUrl(APP, "openid", Pkce.generateCodeVerifier()), null);
      assertEquals(
          List.of("Path=/", "HttpOnly", "SameSite=Lax", "Secure"),
          attributes(onHttps.headers().first("Set-Cookie").orElseThrow()));
      assertEquals(
          List.of("Path=/", "HttpOnly", "SameSite=Lax"),
          attributes(onHttp.headers().first("Set-Cookie").orElseThrow()));
    }

    List<String> attributes(String cookie) {
      List<String> parts = List.of(cookie.split("; ", -1));
      return parts.subList(1, parts.size());
    }

    @Test
    void reportsEachBrowsersDeviceAndRevokesABrowsersEarlierCredential()
        throws InterruptedException {
      String person = addPerson();
      Browser phone = new Browser();
      tenant.signInAs(person, new FakeTenantSignIn(null, "Phone Browser", "192.0.2.10"));
      Secret onPhone = authorize(APP, APP_SECRET, phone);
      clock.advance(Duration.ofMinutes(1));
      Secret againOnPhone = authorize(APP, APP_SECRET, phone);
      tenant.signInAs(person, new FakeTenantSignIn(null, "Laptop Browser", null));
      clock.advance(Duration.ofMinutes(1));
      Secret onLaptop = authorize();

      List<Map<String, @Nullable Object>> listed = sessionsOf(onLaptop);
      assertEquals(
          List.of("Laptop Browser", "Phone Browser"),
          listed.stream().map(s -> s.get("userAgent")).toList());
      assertEquals(
          java.util.Arrays.asList(null, "192.0.2.10"),
          listed.stream().map(s -> s.get("ipAddress")).toList());
      assertEquals(listed.get(1).get("id"), currentOf(againOnPhone));
      assertEquals(401, http.call(onPhone, "GET", "/api/account/sessions").status());
    }

    @Test
    void keepsAThirdPartyAppsCredentialsApartFromTheLoginSessionTheyCameFrom()
        throws InterruptedException {
      String person = addPerson();
      Browser phoneBrowser = new Browser();
      tenant.signInAs(person, new FakeTenantSignIn(null, "Phone Browser", null));
      Secret firstParty = authorize(APP, APP_SECRET, phoneBrowser);
      Secret thirdParty = authorize(PARTNER, PARTNER_SECRET, phoneBrowser);
      Object phone = sessionsOf(firstParty).get(0).get("id");
      assertEquals(phone, currentOf(thirdParty));
      Secret firstPartyAgain = authorize(APP, APP_SECRET, phoneBrowser);
      assertEquals(401, status(firstParty));
      assertEquals(200, status(thirdParty), "a first-party sign-in revoked a third-party one");

      revoke(thirdParty, PARTNER, PARTNER_SECRET);
      assertEquals(
          List.of(phone), sessionsOf(firstPartyAgain).stream().map(s -> s.get("id")).toList());

      Secret partnerAgain = authorize(PARTNER, PARTNER_SECRET, phoneBrowser);
      tenant.signInAs(person, new FakeTenantSignIn(null, "Laptop Browser", null));
      Secret onLaptop = authorize();
      assertEquals(204, http.call(onLaptop, "DELETE", "/api/account/sessions/" + phone).status());
      assertEquals(401, status(firstPartyAgain));
      assertEquals(200, status(partnerAgain), "ending the session revoked a third-party token");
    }

    @Test
    void leavesALoginSessionAloneWhenAnotherAppPresentsOneOfItsTokens()
        throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person);
      Map<String, @Nullable Object> issued = authorizeTokens(APP, APP_SECRET, null);
      String refreshToken = (String) java.util.Objects.requireNonNull(issued.get("refresh_token"));
      revoke(Secret.of(refreshToken), PARTNER, PARTNER_SECRET);
      Reply refreshed =
          http.post(
              "/api/oauth2/token",
              basic(PARTNER, PARTNER_SECRET),
              params("grant_type", "refresh_token", "refresh_token", refreshToken));
      assertNotEquals(200, refreshed.status(), "another app refreshed this app's token");
      assertEquals(1, sessionsOf(access(issued)).size());
    }

    @Test
    void endsTheLoginSessionWhenAReplayedRefreshTokenRevokesItsFamily()
        throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person, new FakeTenantSignIn(null, "Phone Browser", null));
      Map<String, @Nullable Object> issued = authorizeTokens(APP, APP_SECRET, null);
      String refreshToken = (String) java.util.Objects.requireNonNull(issued.get("refresh_token"));
      tenant.signInAs(person, new FakeTenantSignIn(null, "Laptop Browser", null));
      Secret onLaptop = authorize();
      Reply rotated =
          http.post(
              "/api/oauth2/token",
              basic(APP, APP_SECRET),
              params("grant_type", "refresh_token", "refresh_token", refreshToken));
      assertEquals(200, rotated.status(), String.valueOf(rotated.body()));
      assertEquals(2, sessionsOf(onLaptop).size());

      Reply replayed =
          http.post(
              "/api/oauth2/token",
              basic(APP, APP_SECRET),
              params("grant_type", "refresh_token", "refresh_token", refreshToken));
      assertEquals(400, replayed.status());
      assertEquals(401, status(access(rotated.map())));
      assertEquals(
          List.of("Laptop Browser"),
          sessionsOf(onLaptop).stream().map(s -> s.get("userAgent")).toList());
    }

    @Test
    void signsThePersonInAgainWhenTheirLoginWasEndedFromAnotherDevice()
        throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person, new FakeTenantSignIn(null, "Phone Browser", null));
      Secret onPhone = authorize();
      Object phoneSession = sessionsOf(onPhone).get(0).get("id");
      tenant.signInAs(person, new FakeTenantSignIn(null, "Laptop Browser", null));
      Secret onLaptop = authorize();
      assertEquals(
          204, http.call(onLaptop, "DELETE", "/api/account/sessions/" + phoneSession).status());
      tenant.signInAs(person, new FakeTenantSignIn(null, "Phone Browser", null));
      List<Map<String, @Nullable Object>> listed = sessionsOf(authorize());
      assertEquals(2, listed.size());
      assertFalse(listed.stream().anyMatch(s -> phoneSession.equals(s.get("id"))));
    }

    @Test
    void givesAMintedAccessTokenNoLoginSession() throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person);
      Secret signedIn = authorize();
      Secret minted = mint(person);
      assertEquals(List.of(false), sessionsOf(minted).stream().map(s -> s.get("current")).toList());
      Reply refused = http.call(minted, "POST", "/api/account/sessions/revoke-others");
      assertEquals(409, refused.status());
      assertEquals("current_session_required", refused.map().get("reason"));
      Object current = currentOf(signedIn);
      Reply self = http.call(signedIn, "DELETE", "/api/account/sessions/" + current);
      assertEquals(409, self.status());
      assertEquals("current_session", self.map().get("reason"));
      assertEquals(
          404, http.call(minted, "DELETE", "/api/account/sessions/" + UUID.randomUUID()).status());
      assertEquals(
          400,
          http.call(signedIn, "DELETE", "/api/account/sessions/" + current, Map.of("a", 1))
              .status());
    }

    @Test
    void revokesEveryOtherSessionOfThePerson() throws InterruptedException {
      String person = addPerson();
      tenant.signInAs(person);
      Secret other = authorize();
      Secret current = authorize();
      Reply revoked = http.call(current, "POST", "/api/account/sessions/revoke-others", Map.of());
      assertEquals(200, revoked.status());
      assertEquals(1L, revoked.map().get("revoked"));
      assertEquals(401, status(other));
      assertEquals(1, sessionsOf(current).size());
      assertEquals(
          400,
          http.call(current, "POST", "/api/account/sessions/revoke-others", List.of()).status());
    }

    @Test
    void answersTheMetadataBucketAPersonWasSeededWith() throws InterruptedException {
      String person = addPerson(b -> b.userMetadata(Map.of("plan", "trial")));
      Reply reply = http.call(mint(person), "GET", "/api/account");
      assertEquals(Map.of("userMetadata", Map.of("plan", "trial")), reply.body());
      assertEquals("no-store", reply.response().headers().first("Cache-Control").orElse(null));
    }

    @Test
    void mergesMetadataAndDropsKeysSetToNull() throws InterruptedException {
      String person = addPerson(b -> b.userMetadata(Map.of("plan", "trial", "seat", 2)));
      Map<String, @Nullable Object> patch = new LinkedHashMap<>();
      patch.put("plan", null);
      patch.put("theme", "dark");
      Reply reply = http.call(mint(person), "PATCH", "/api/account", Map.of("userMetadata", patch));
      assertEquals(200, reply.status(), String.valueOf(reply.body()));
      assertEquals(Map.of("userMetadata", Map.of("seat", 2L, "theme", "dark")), reply.body());
      assertEquals(
          400, http.call(mint(person), "PATCH", "/api/account", Map.of("name", "x")).status());
      assertEquals(
          400,
          http.call(mint(person), "PATCH", "/api/account", Map.of("userMetadata", "x")).status());
      Object deep = "leaf";
      for (int i = 0; i < 9; i++) {
        deep = List.of(deep);
      }
      assertEquals(
          400,
          http.call(
                  mint(person), "PATCH", "/api/account", Map.of("userMetadata", Map.of("d", deep)))
              .status());
      assertEquals(
          400,
          http.call(
                  mint(person),
                  "PATCH",
                  "/api/account",
                  Map.of("userMetadata", Map.of("nul", "a\u0000b")))
              .status());
    }

    @Test
    void refusesAMetadataBucketLargerThanSixteenKilobytes() throws InterruptedException {
      String person = addPerson();
      Reply reply =
          http.call(
              mint(person),
              "PATCH",
              "/api/account",
              Map.of("userMetadata", Map.of("notes", "x".repeat(16 * 1024))));
      assertEquals(400, reply.status());
    }

    @Test
    void offersAnOrganizationRoleTheTenantDefinedUnderTheNameItWasGiven()
        throws InterruptedException {
      tenant.defineOrganizationRole(FakeTenantOrganizationRole.of("reviewer").withName("Reviewer"));
      String owner = addPerson();
      String invitee = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Reviewed");
      Reply roles =
          http.call(ownerToken, "GET", "/api/organizations/" + organizationId + "/member-roles");
      assertTrue(
          roles.list().stream()
              .map(FakeTenantTest::asMap)
              .anyMatch(r -> "reviewer".equals(r.get("slug")) && "Reviewer".equals(r.get("name"))));
      invite(ownerToken, organizationId, invitee + "@example.com", "reviewer");
      Reply waiting = http.call(mint(invitee), "GET", "/api/organizations/offers");
      List<?> offers = (List<?>) java.util.Objects.requireNonNull(waiting.map().get("offers"));
      assertEquals(
          List.of("Reviewer"), offers.stream().map(o -> asMap(o).get("roleName")).toList());
    }

    @Test
    void refusesToDefineARoleThatShadowsABuiltInTier() {
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.defineOrganizationRole(FakeTenantOrganizationRole.of("owner")));
    }

    @Test
    void pagesTheMembersListingTwentyAtATimeByDefault() throws InterruptedException {
      String organizationId = UUID.randomUUID().toString();
      tenant.addOrganization(FakeTenantOrganization.of(organizationId, "big-" + organizationId));
      List<String> people = new ArrayList<>();
      for (int i = 0; i < 25; i++) {
        String person = addPerson();
        people.add(person);
        tenant.addMember(organizationId, person);
      }
      Secret token = mint(people.get(0), organizationId);
      Reply first = http.call(token, "GET", "/api/organizations/" + organizationId + "/members");
      List<?> firstData = (List<?>) java.util.Objects.requireNonNull(first.map().get("data"));
      Map<String, @Nullable Object> cursors = asMap(first.map().get("cursors"));
      assertEquals(20, firstData.size());
      assertEquals(true, first.map().get("hasMore"));
      assertNull(cursors.get("prev"));
      Reply second = page(token, organizationId, (String) cursors.get("next"));
      List<?> secondData = (List<?>) java.util.Objects.requireNonNull(second.map().get("data"));
      assertEquals(5, secondData.size());
      assertEquals(false, second.map().get("hasMore"));
      List<Object> seen = new ArrayList<>();
      for (Object row : firstData) {
        seen.add(java.util.Objects.requireNonNull(asMap(row).get("userId")));
      }
      for (Object row : secondData) {
        seen.add(java.util.Objects.requireNonNull(asMap(row).get("userId")));
      }
      assertEquals(new HashSet<Object>(people), new HashSet<>(seen));
      assertEquals(25, seen.size());
      Reply back =
          page(token, organizationId, (String) asMap(second.map().get("cursors")).get("prev"));
      assertEquals(firstData, back.map().get("data"));
      Reply small =
          http.call(token, "GET", "/api/organizations/" + organizationId + "/members?limit=0");
      assertEquals(1, ((List<?>) java.util.Objects.requireNonNull(small.map().get("data"))).size());
      Reply junk =
          http.call(
              token,
              "GET",
              "/api/organizations/" + organizationId + "/members?limit=many&cursor=%25%25");
      assertEquals(20, ((List<?>) java.util.Objects.requireNonNull(junk.map().get("data"))).size());
      Reply past = page(token, organizationId, encodeCursor("~", "next"));
      assertEquals(List.of(), past.map().get("data"));
      assertEquals(false, past.map().get("hasMore"));
    }

    String encodeCursor(String id, String direction) {
      return Base64.getEncoder()
          .encodeToString(
              Json.write(Map.of("id", id, "direction", direction))
                  .getBytes(StandardCharsets.UTF_8));
    }

    Reply page(Secret token, String organizationId, @Nullable String cursor)
        throws InterruptedException {
      assertNotNull(cursor);
      return http.call(
          token,
          "GET",
          "/api/organizations/"
              + organizationId
              + "/members?cursor="
              + URLEncoder.encode(cursor, StandardCharsets.UTF_8));
    }

    @Test
    void withdrawsItsOffersWhenAnOrganizationIsDeleted() throws InterruptedException {
      String owner = addPerson();
      String invitee = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Doomed");
      Map<String, @Nullable Object> offered =
          invite(ownerToken, organizationId, invitee + "@example.com", "member");
      assertEquals("membership", offered.get("status"));
      assertEquals(
          204, http.call(ownerToken, "DELETE", "/api/organizations/" + organizationId).status());
      Secret inviteeToken = mint(invitee);
      Reply waiting = http.call(inviteeToken, "GET", "/api/organizations/offers");
      assertEquals(List.of(), waiting.map().get("offers"));
      Reply accepted =
          http.call(
              inviteeToken,
              "POST",
              "/api/organizations/offers/"
                  + asMap(offered.get("membership")).get("id")
                  + "/accept");
      assertEquals("invalid", accepted.map().get("status"));
    }

    @Test
    void storesAReturnToOnARegisteredOriginOrOnTheTenantsOwnHost() throws InterruptedException {
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Returning");
      for (String returnTo : List.of("https://app.test/welcome", "/organization-invite")) {
        Reply offered =
            http.call(
                ownerToken,
                "POST",
                "/api/organizations/" + organizationId + "/invitations",
                Map.of(
                    "email",
                    UUID.randomUUID() + "@example.com",
                    "role",
                    "member",
                    "return_to",
                    returnTo));
        assertEquals(201, offered.status(), String.valueOf(offered.body()));
        assertEquals(returnTo, asMap(offered.map().get("invitation")).get("returnTo"));
      }
      for (Object returnTo :
          List.of("https://evil.test/", "//evil.test", "javascript:alert(1)", "", 5, "/\u0001")) {
        Reply refused =
            http.call(
                ownerToken,
                "POST",
                "/api/organizations/" + organizationId + "/invitations",
                Map.of(
                    "email",
                    UUID.randomUUID() + "@example.com",
                    "role",
                    "member",
                    "return_to",
                    returnTo));
        assertEquals(400, refused.status(), String.valueOf(returnTo));
      }
    }

    @Test
    void refusesAnInvitationListingFilteredByAStatusItDoesNotKnow() throws InterruptedException {
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Filtered");
      assertEquals(
          400,
          http.call(
                  ownerToken,
                  "GET",
                  "/api/organizations/" + organizationId + "/invitations?status=accepted")
              .status());
    }

    @Test
    void answersAnInvitationOlderThanSevenDaysAsExpired() throws InterruptedException {
      String address = UUID.randomUUID() + "@example.com";
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Expiring");
      Map<String, @Nullable Object> offered = invite(ownerToken, organizationId, address, "member");
      String holder = addPerson(b -> b.email(address));
      clock.advance(Duration.ofDays(8));
      Secret holderToken = mint(holder);
      Reply waiting = http.call(holderToken, "GET", "/api/organizations/offers");
      assertEquals(List.of(), waiting.map().get("offers"), "an expired invitation was offered");
      Reply accepted =
          http.call(
              holderToken,
              "POST",
              "/api/organizations/offers/"
                  + asMap(offered.get("invitation")).get("id")
                  + "/accept");
      assertEquals("expired", accepted.map().get("status"));
      Reply listed =
          http.call(
              mint(addPerson()),
              "GET",
              "/api/organizations/" + organizationId + "/invitations?status=outstanding");
      assertEquals(404, listed.status(), "a stranger read the invitations");
    }

    @Test
    void refusesToLinkAnAccountToAPersonItDoesNotKnow() {
      assertThrows(
          IllegalArgumentException.class,
          () -> tenant.linkAccount("nobody", new FakeTenantLinkedAccount("github", null, null)));
    }

    @Test
    void listsAndUnlinksLinkedAccountsButNotTheLastWayIn() throws InterruptedException {
      String person = addPerson(b -> b.hasPassword(false));
      String github =
          tenant.linkAccount(person, new FakeTenantLinkedAccount("github", null, "a@x.test"));
      String google =
          tenant.linkAccount(person, new FakeTenantLinkedAccount("google", "Google", null));
      Secret token = mint(person);
      Reply listed = http.call(token, "GET", "/api/account/linked-accounts");
      assertEquals(false, listed.map().get("hasPassword"));
      List<?> identities =
          (List<?>) java.util.Objects.requireNonNull(listed.map().get("identities"));
      assertEquals(
          List.of("github", "Google"),
          identities.stream().map(i -> asMap(i).get("displayName")).toList());
      assertEquals(
          400,
          http.call(token, "DELETE", "/api/account/linked-accounts/" + github, Map.of("x", 1))
              .status());
      assertEquals(
          204, http.call(token, "DELETE", "/api/account/linked-accounts/" + github).status());
      Reply last = http.call(token, "DELETE", "/api/account/linked-accounts/" + google);
      assertEquals(409, last.status());
      assertEquals("last_method", last.map().get("reason"));
      assertEquals(
          404,
          http.call(mint(addPerson()), "DELETE", "/api/account/linked-accounts/" + google)
              .status());
    }

    @Test
    void keepsADefinedRolesIdAcrossRedefinition() throws InterruptedException {
      String slug = "auditor-" + UUID.randomUUID();
      String permission = "audits:read-" + UUID.randomUUID();
      String roleId =
          tenant.defineOrganizationRole(FakeTenantOrganizationRole.of(slug).withName("Auditor"));
      String owner = addPerson();
      String member = addPerson();
      String organizationId = createOrganization(mint(owner), "Audited");
      tenant.addMember(organizationId, member);
      grantAppRole(mint(owner), organizationId, member, roleId);
      Secret memberToken = mint(member, organizationId);
      assertFalse(permitted(memberToken, permission));
      assertEquals(
          roleId,
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of(slug).withPermissions(List.of(permission))));
      assertTrue(permitted(memberToken, permission));
      Reply roles =
          http.call(mint(owner), "GET", "/api/organizations/" + organizationId + "/member-roles");
      assertEquals(
          List.of(Map.of("id", roleId, "slug", slug, "name", slug)),
          roles.list().stream().filter(r -> slug.equals(asMap(r).get("slug"))).toList());
    }

    @Test
    void definesARoleUnderTheIdItIsGivenAndRefusesConflictingIds() {
      String id = UUID.randomUUID().toString();
      assertEquals(
          id,
          tenant.defineOrganizationRole(FakeTenantOrganizationRole.of("given-" + id).withId(id)));
      IllegalArgumentException renamed =
          assertThrows(
              IllegalArgumentException.class,
              () ->
                  tenant.defineOrganizationRole(
                      FakeTenantOrganizationRole.of("given-" + id)
                          .withId(UUID.randomUUID().toString())));
      assertTrue(String.valueOf(renamed.getMessage()).contains(id));
      IllegalArgumentException taken =
          assertThrows(
              IllegalArgumentException.class,
              () ->
                  tenant.defineOrganizationRole(
                      FakeTenantOrganizationRole.of("taken-" + id).withId(id)));
      assertTrue(String.valueOf(taken.getMessage()).contains(id));
    }

    @Test
    void answersAGrantedRolesPermissionsOnlyInThatOrganization() throws InterruptedException {
      String permission = "ledgers:close-" + UUID.randomUUID();
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("closer-" + UUID.randomUUID())
                  .withPermissions(List.of(permission)));
      String owner = addPerson();
      String member = addPerson();
      Secret ownerToken = mint(owner);
      String here = createOrganization(ownerToken, "Here");
      String there = createOrganization(ownerToken, "There");
      tenant.addMember(here, member);
      tenant.addMember(there, member);
      grantAppRole(ownerToken, here, member, roleId);
      assertTrue(permitted(mint(member, here), permission));
      assertFalse(permitted(mint(member, there), permission));
      assertFalse(permitted(mint(member), permission));
      Reply held =
          http.call(
              ownerToken, "GET", "/api/organizations/" + here + "/members/" + member + "/roles");
      assertEquals(List.of(roleId), held.list().stream().map(r -> asMap(r).get("id")).toList());
      Reply again =
          http.call(
              ownerToken,
              "POST",
              "/api/organizations/" + here + "/members/" + member + "/roles",
              Map.of("roleId", roleId));
      assertEquals(false, again.map().get("created"));
      assertEquals(
          404,
          http.call(
                  ownerToken,
                  "POST",
                  "/api/organizations/" + here + "/members/" + member + "/roles",
                  Map.of("roleId", "missing"))
              .status());
      assertEquals(
          400,
          http.call(
                  ownerToken,
                  "POST",
                  "/api/organizations/" + here + "/members/" + member + "/roles",
                  Map.of())
              .status());
      assertEquals(
          404,
          http.call(
                  ownerToken,
                  "POST",
                  "/api/organizations/" + here + "/members/" + addPerson() + "/roles",
                  Map.of("roleId", roleId))
              .status());
      Reply builtIn =
          http.call(
              ownerToken,
              "DELETE",
              "/api/organizations/" + here + "/members/" + member + "/roles/admin");
      assertEquals(403, builtIn.status());
      assertEquals(
          204,
          http.call(
                  ownerToken,
                  "DELETE",
                  "/api/organizations/" + here + "/members/" + member + "/roles/" + roleId)
              .status());
      assertEquals(
          404,
          http.call(
                  ownerToken,
                  "DELETE",
                  "/api/organizations/" + here + "/members/" + member + "/roles/" + roleId)
              .status());
    }

    @Test
    void stopsConferringADeregisteredKeyFromEverySource() throws InterruptedException {
      String gone = "vaults:open-" + UUID.randomUUID();
      String kept = "vaults:list-" + UUID.randomUUID();
      String vault = UUID.randomUUID().toString();
      tenant.registerResourceType("vault");
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("keyholder-" + UUID.randomUUID())
                  .withPermissions(List.of(gone, kept)));
      String owner = addPerson();
      String member = addPerson(b -> b.permissions(List.of(gone)));
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Vaulted");
      tenant.addMember(organizationId, member, new FakeTenantMembership(List.of(), List.of(gone)));
      grantAppRole(ownerToken, organizationId, member, roleId);
      tenant.grant(
          FakeTenantGrant.of("vault", vault, FakeTenantSubject.user(member), List.of(gone)));
      assertTrue(permitted(mint(member), gone));
      assertTrue(onVault(mint(member), gone, vault));

      tenant.deregisterPermission(gone);

      Secret memberToken = mint(member, organizationId);
      assertFalse(permitted(memberToken, gone));
      assertFalse(permitted(mint(member), gone));
      assertFalse(onVault(mint(member), gone, vault));
      assertTrue(permitted(memberToken, kept), "the role's live key lapsed");
      Reply held =
          http.call(
              ownerToken,
              "GET",
              "/api/organizations/" + organizationId + "/members/" + member + "/roles");
      assertEquals(1, held.list().size());
      assertEquals(roleId, asMap(held.list().get(0)).get("id"));
      assertEquals(List.of(kept), asMap(held.list().get(0)).get("permissions"));
      Reply filtered =
          http.call(
              ownerToken,
              "GET",
              "/api/organizations/" + organizationId + "/member-roles?permission=" + gone);
      assertEquals(
          List.of("owner", "admin", "member"),
          filtered.list().stream().map(r -> asMap(r).get("slug")).toList());
      IllegalArgumentException relock =
          assertThrows(
              IllegalArgumentException.class,
              () ->
                  tenant.defineOrganizationRole(
                      FakeTenantOrganizationRole.of("relock-" + UUID.randomUUID())
                          .withPermissions(List.of(kept, gone))));
      assertTrue(String.valueOf(relock.getMessage()).contains(gone));
    }

    boolean onVault(Secret accessToken, String permission, String vault)
        throws InterruptedException {
      Reply reply =
          http.call(
              accessToken,
              "POST",
              "/api/check",
              Map.of(
                  "permissions",
                  List.of(permission),
                  "resource",
                  Map.of("type", "vault", "id", vault)));
      assertEquals(200, reply.status());
      return Boolean.TRUE.equals(asMap(reply.map().get("results")).get(permission));
    }

    @Test
    void filtersMemberRolesByPermission() throws InterruptedException {
      String key = "k-" + UUID.randomUUID();
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("holder-" + UUID.randomUUID())
                  .withPermissions(List.of(key)));
      tenant.defineOrganizationRole(FakeTenantOrganizationRole.of("other-" + UUID.randomUUID()));
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Filtered");
      String path = "/api/organizations/" + organizationId + "/member-roles";
      Reply filtered = http.call(ownerToken, "GET", path + "?permission=" + key);
      assertEquals(4, filtered.list().size());
      assertEquals(roleId, asMap(filtered.list().get(3)).get("id"));
      assertEquals(400, http.call(ownerToken, "GET", path + "?permission=").status());
      StringBuilder many = new StringBuilder("?permission=a");
      for (int i = 0; i < 500; i++) {
        many.append("&permission=a");
      }
      assertEquals(400, http.call(ownerToken, "GET", path + many).status());
    }

    @Test
    void endsTheApplicationRolesAMembershipHeldWhenRemoveMemberEndsIt()
        throws InterruptedException {
      String permission = "boards:pin-" + UUID.randomUUID();
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("pinner-" + UUID.randomUUID())
                  .withPermissions(List.of(permission)));
      String owner = addPerson();
      String member = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Pinned");
      tenant.addMember(organizationId, member);
      grantAppRole(ownerToken, organizationId, member, roleId);
      tenant.removeMember(organizationId, member);
      tenant.removeMember("nowhere", member);
      tenant.addMember(organizationId, member);
      assertFalse(permitted(mint(member, organizationId), permission));
      Reply held =
          http.call(
              ownerToken,
              "GET",
              "/api/organizations/" + organizationId + "/members/" + member + "/roles");
      assertEquals(List.of(), held.body());
    }

    @Test
    void endsThePermissionsAMembershipWasSeededWithWhenAManagerRevokesTheLastOfIt()
        throws InterruptedException {
      String permission = "rotas:edit-" + UUID.randomUUID();
      String owner = addPerson();
      String member = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Rota");
      tenant.addMember(
          organizationId, member, new FakeTenantMembership(List.of(), List.of(permission)));
      assertTrue(permitted(mint(member, organizationId), permission));
      assertEquals(
          204,
          http.call(
                  ownerToken,
                  "DELETE",
                  "/api/organizations/" + organizationId + "/members/" + member + "/member")
              .status());
      Map<String, @Nullable Object> offered =
          invite(ownerToken, organizationId, member + "@example.com", "member");
      Reply accepted =
          http.call(
              mint(member),
              "POST",
              "/api/organizations/offers/"
                  + asMap(offered.get("membership")).get("id")
                  + "/accept");
      assertEquals("accepted", accepted.map().get("status"));
      assertFalse(permitted(mint(member, organizationId), permission));
    }

    @Test
    void forgetsAnOrganizationsApplicationRolesWhenItIsDeleted() throws InterruptedException {
      String permission = "archives:seal-" + UUID.randomUUID();
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("sealer-" + UUID.randomUUID())
                  .withPermissions(List.of(permission)));
      String owner = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Sealed");
      grantAppRole(ownerToken, organizationId, owner, roleId);
      assertEquals(
          204, http.call(ownerToken, "DELETE", "/api/organizations/" + organizationId).status());
      tenant.addOrganization(FakeTenantOrganization.of(organizationId, "sealed-" + owner));
      tenant.addMember(organizationId, owner);
      assertFalse(permitted(mint(owner, organizationId), permission));
    }

    @Test
    void managesAnOrganizationThroughItsApi() throws InterruptedException {
      String owner = addPerson();
      String admin = addPerson();
      String member = addPerson(b -> b.name("Member Name"));
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Managed");
      String path = "/api/organizations/" + organizationId;
      tenant.addMember(
          organizationId, admin, new FakeTenantMembership(List.of("admin"), List.of()));
      Reply fetched = http.call(ownerToken, "GET", path);
      assertEquals("Managed", fetched.map().get("name"));
      assertEquals(Map.of(), fetched.map().get("metadata"));
      assertTrue(String.valueOf(fetched.map().get("createdAt")).endsWith(".000Z"));
      Reply listed = http.call(ownerToken, "GET", "/api/organizations");
      assertEquals(
          1, ((List<?>) java.util.Objects.requireNonNull(listed.map().get("data"))).size());

      Reply patched =
          http.call(
              ownerToken,
              "PATCH",
              path,
              Map.of("name", "Renamed", "slug", "renamed-" + owner, "metadata", Map.of("a", 1)));
      assertEquals(200, patched.status(), String.valueOf(patched.body()));
      assertEquals("Renamed", patched.map().get("name"));
      assertEquals(Map.of("a", 1L), patched.map().get("metadata"));
      assertEquals(400, http.call(ownerToken, "PATCH", path, Map.of("name", "")).status());
      assertEquals(400, http.call(ownerToken, "PATCH", path, Map.of("slug", "Bad Slug")).status());
      assertEquals(400, http.call(ownerToken, "PATCH", path, Map.of("metadata", 1)).status());
      assertEquals(400, http.call(ownerToken, "PATCH", path, List.of()).status());
      String otherSlug = "other-" + owner;
      http.call(
          ownerToken, "POST", "/api/organizations", Map.of("name", "Other", "slug", otherSlug));
      Reply clash = http.call(ownerToken, "PATCH", path, Map.of("slug", otherSlug));
      assertEquals(409, clash.status());
      assertEquals("organizations_tenant_slug_unique", clash.map().get("constraint"));
      Reply duplicate =
          http.call(
              ownerToken, "POST", "/api/organizations", Map.of("name", "Again", "slug", otherSlug));
      assertEquals(409, duplicate.status());
      assertEquals(
          400,
          http.call(ownerToken, "POST", "/api/organizations", Map.of("name", "x", "slug", "-"))
              .status());
      assertEquals(
          400,
          http.call(
                  ownerToken,
                  "POST",
                  "/api/organizations",
                  Map.of("name", "x", "slug", "ok-" + owner, "metadata", "no"))
              .status());
      assertEquals(400, http.call(ownerToken, "POST", "/api/organizations", "text").status());
      assertEquals(
          400,
          http.call(
                  ownerToken, "POST", "/api/organizations", Map.of("name", "a\u0007", "slug", "s"))
              .status());

      Secret adminToken = mint(admin);
      Secret memberToken = mint(member);
      assertEquals(404, http.call(memberToken, "GET", path).status());
      Reply ownerInvite =
          http.call(
              adminToken,
              "POST",
              path + "/invitations",
              Map.of("email", "x@example.com", "role", "owner"));
      assertEquals(403, ownerInvite.status());
      Reply invited =
          http.call(
              adminToken,
              "POST",
              path + "/invitations",
              Map.of("email", member + "@EXAMPLE.com", "role", "member"));
      assertEquals(201, invited.status(), String.valueOf(invited.body()));
      assertEquals("membership", invited.map().get("status"));
      Reply again =
          http.call(
              adminToken,
              "POST",
              path + "/invitations",
              Map.of("email", member + "@example.com", "role", "member"));
      assertEquals(409, again.status());
      assertEquals("organization_memberships_unique", again.map().get("constraint"));
      Reply offers = http.call(memberToken, "GET", "/api/organizations/offers");
      List<?> offered = (List<?>) java.util.Objects.requireNonNull(offers.map().get("offers"));
      assertEquals("Renamed", asMap(offered.get(0)).get("organizationName"));
      assertEquals(
          "accepted",
          http.call(
                  memberToken,
                  "POST",
                  "/api/organizations/offers/" + asMap(offered.get(0)).get("id") + "/accept")
              .map()
              .get("status"));
      Reply members = http.call(adminToken, "GET", path + "/members");
      List<?> rows = (List<?>) java.util.Objects.requireNonNull(members.map().get("data"));
      assertEquals(3, rows.size());
      assertTrue(
          rows.stream()
              .map(FakeTenantTest::asMap)
              .anyMatch(r -> "Member Name".equals(r.get("name")) && !r.containsKey("returnTo")));

      assertEquals(
          400,
          http.call(
                  adminToken,
                  "POST",
                  path + "/invitations",
                  Map.of("email", "bad", "role", "member"))
              .status());
      assertEquals(
          400,
          http.call(
                  adminToken, "POST", path + "/invitations", Map.of("email", "a@b.co", "role", "R"))
              .status());
      assertEquals(
          400,
          http.call(
                  adminToken,
                  "POST",
                  path + "/invitations",
                  Map.of("email", "a@b.co", "role", "undefined-role"))
              .status());
      assertEquals(
          400,
          http.call(
                  adminToken,
                  "POST",
                  path + "/invitations",
                  Map.of("email", member + "@example.com", "role", "undefined-role"))
              .status());
      assertEquals(400, http.call(adminToken, "POST", path + "/invitations", 1).status());
      Map<String, @Nullable Object> invitation =
          asMap(invite(adminToken, organizationId, "new@example.com", "member").get("invitation"));
      Reply twice =
          http.call(
              adminToken,
              "POST",
              path + "/invitations",
              Map.of("email", "new@example.com", "role", "member"));
      assertEquals(409, twice.status());
      Reply outstanding = http.call(adminToken, "GET", path + "/invitations?status=outstanding");
      assertEquals(
          1, ((List<?>) java.util.Objects.requireNonNull(outstanding.map().get("data"))).size());
      assertEquals(
          204,
          http.call(adminToken, "DELETE", path + "/invitations/" + invitation.get("id")).status());
      assertEquals(
          404,
          http.call(adminToken, "DELETE", path + "/invitations/" + invitation.get("id")).status());

      assertEquals(
          403, http.call(adminToken, "DELETE", path + "/members/" + owner + "/owner").status());
      Reply lastOwner = http.call(ownerToken, "DELETE", path + "/members/" + owner + "/owner");
      assertEquals(409, lastOwner.status());
      assertEquals(
          404, http.call(ownerToken, "DELETE", path + "/members/" + member + "/admin").status());
      assertEquals(
          204, http.call(adminToken, "DELETE", path + "/members/" + member + "/member").status());

      assertEquals(403, http.call(adminToken, "DELETE", path).status());
      tenant.registerResourceType("vault");
      tenant.grant(
          FakeTenantGrant.of(
              "vault", "v-1", FakeTenantSubject.organization(organizationId), List.of("x")));
      Reply holding = http.call(ownerToken, "DELETE", path);
      assertEquals(409, holding.status());
      assertTrue(String.valueOf(holding.map().get("detail")).contains("vault v-1"));
      assertEquals(404, http.call(ownerToken, "GET", path + "/members/%C3%28/roles").status());
    }

    @Test
    void refusesEveryManagementCallFromSomeoneWhoDoesNotManageTheOrganization()
        throws InterruptedException {
      String owner = addPerson();
      String member = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Guarded");
      tenant.addMember(organizationId, member);
      String path = "/api/organizations/" + organizationId;
      for (Secret outsider : List.of(mint(addPerson()), mint(member))) {
        for (String[] call :
            List.of(
                new String[] {"PATCH", path},
                new String[] {"DELETE", path},
                new String[] {"GET", path + "/member-roles"},
                new String[] {"GET", path + "/members/" + owner + "/roles"},
                new String[] {"POST", path + "/members/" + owner + "/roles"},
                new String[] {"DELETE", path + "/members/" + owner + "/roles/r"},
                new String[] {"DELETE", path + "/members/" + owner + "/owner"},
                new String[] {"POST", path + "/invitations"},
                new String[] {"GET", path + "/invitations"},
                new String[] {"DELETE", path + "/invitations/i"})) {
          Reply refused = http.call(outsider, call[0], call[1], Map.of());
          assertEquals(404, refused.status(), call[0] + " " + call[1]);
          assertEquals("Organization not found", refused.map().get("detail"));
        }
      }
      Secret stranger = mint(addPerson());
      assertEquals(404, http.call(stranger, "GET", path).status());
      assertEquals(404, http.call(stranger, "GET", path + "/members").status());
      assertEquals(200, http.call(mint(member), "GET", path + "/members").status());
      assertEquals(
          List.of(),
          http.call(stranger, "GET", "/api/organizations").map().get("data"),
          "an outsider listed an organization it is not in");
    }

    @Test
    void acceptsAnInvitationOnceThePersonSignsUpWithItsAddress() throws InterruptedException {
      String address = "Invited-" + UUID.randomUUID() + "@Example.com";
      String owner = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Inviting");
      String path = "/api/organizations/" + organizationId;
      Map<String, @Nullable Object> invitation =
          asMap(invite(ownerToken, organizationId, address, "member").get("invitation"));
      assertEquals(address.toLowerCase(java.util.Locale.ROOT), invitation.get("email"));
      assertEquals(owner, invitation.get("invitedByUserId"));
      Reply unaccepted = http.call(ownerToken, "GET", path + "/invitations?status=unaccepted");
      assertEquals(
          1, ((List<?>) java.util.Objects.requireNonNull(unaccepted.map().get("data"))).size());
      String invitee = addPerson(b -> b.email(address));
      Secret inviteeToken = mint(invitee);
      Reply waiting = http.call(inviteeToken, "GET", "/api/organizations/offers");
      List<?> offers = (List<?>) java.util.Objects.requireNonNull(waiting.map().get("offers"));
      assertEquals(1, offers.size());
      assertEquals("Inviting", asMap(offers.get(0)).get("organizationName"));
      assertEquals("Member", asMap(offers.get(0)).get("roleName"));
      assertNull(waiting.map().get("unverifiedEmail"));
      Reply accepted =
          http.call(
              inviteeToken,
              "POST",
              "/api/organizations/offers/" + invitation.get("id") + "/accept");
      assertEquals("accepted", accepted.map().get("status"));
      Map<String, @Nullable Object> membership = asMap(accepted.map().get("membership"));
      assertEquals(invitee, membership.get("userId"));
      assertEquals(owner, membership.get("invitedByUserId"));
      assertNotNull(membership.get("acceptedAt"));
      assertEquals(
          "invalid",
          http.call(
                  inviteeToken,
                  "POST",
                  "/api/organizations/offers/" + invitation.get("id") + "/accept")
              .map()
              .get("status"),
          "an invitation was accepted twice");
      Reply all = http.call(ownerToken, "GET", path + "/invitations");
      assertEquals(1, ((List<?>) java.util.Objects.requireNonNull(all.map().get("data"))).size());
      assertEquals(
          List.of(),
          http.call(ownerToken, "GET", path + "/invitations?status=unaccepted").map().get("data"));
      assertEquals(
          404,
          http.call(ownerToken, "DELETE", path + "/invitations/" + invitation.get("id")).status());
      invite(ownerToken, organizationId, "other-" + address, "admin");

      String other = createOrganization(ownerToken, "Elsewhere");
      Map<String, @Nullable Object> elsewhere =
          asMap(invite(ownerToken, other, "late-" + address, "member").get("invitation"));
      assertEquals(
          404,
          http.call(ownerToken, "DELETE", path + "/invitations/" + elsewhere.get("id")).status());
      String late = addPerson(b -> b.email("late-" + address));
      assertEquals(204, http.call(ownerToken, "DELETE", "/api/organizations/" + other).status());
      assertEquals(
          "invalid",
          http.call(
                  mint(late),
                  "POST",
                  "/api/organizations/offers/" + elsewhere.get("id") + "/accept")
              .map()
              .get("status"));
    }

    @Test
    void withdrawsAPersonsInvitationsWhenTheirMembershipEnds() throws InterruptedException {
      String owner = addPerson();
      String member = addPerson(b -> b.name("Named"));
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Ending");
      String path = "/api/organizations/" + organizationId;
      tenant.addMember(
          organizationId, owner, new FakeTenantMembership(List.of("owner"), List.of()));
      tenant.addMember(organizationId, member);
      tenant.addMember(organizationId, "ghost");
      Reply pending =
          http.call(
              ownerToken,
              "POST",
              path + "/invitations",
              Map.of("email", member + "@example.com", "role", "admin", "return_to", "/next"));
      assertEquals(201, pending.status(), String.valueOf(pending.body()));
      assertEquals("/next", asMap(pending.map().get("membership")).get("returnTo"));
      String roleId =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("b-" + UUID.randomUUID()).withName("B"));
      String second =
          tenant.defineOrganizationRole(
              FakeTenantOrganizationRole.of("a-" + UUID.randomUUID()).withName("A"));
      grantAppRole(ownerToken, organizationId, member, roleId);
      grantAppRole(ownerToken, organizationId, member, second);
      Reply held = http.call(ownerToken, "GET", path + "/members/" + member + "/roles");
      assertEquals(List.of("A", "B"), held.list().stream().map(r -> asMap(r).get("name")).toList());
      assertEquals(
          404, http.call(ownerToken, "GET", path + "/members/" + addPerson() + "/roles").status());
      Reply members = http.call(ownerToken, "GET", path + "/members?limit=1e2");
      List<?> rows = (List<?>) java.util.Objects.requireNonNull(members.map().get("data"));
      assertEquals(3, rows.size(), "a pending grant was listed as a member");
      assertTrue(
          rows.stream()
              .map(FakeTenantTest::asMap)
              .anyMatch(r -> "Unknown user".equals(r.get("name"))));
      assertTrue(
          rows.stream().map(FakeTenantTest::asMap).anyMatch(r -> "Named".equals(r.get("name"))));
      assertEquals(
          204, http.call(ownerToken, "DELETE", path + "/members/" + member + "/admin").status());
      String address = UUID.randomUUID() + "@example.com";
      String invitee = addPerson(b -> b.email(address));
      tenant.addMember(organizationId, invitee);
      Map<String, @Nullable Object> invitation =
          asMap(invite(ownerToken, organizationId, "X" + address, "admin").get("invitation"));
      assertNotNull(invitation.get("expiresAt"));
      assertEquals(
          204, http.call(ownerToken, "DELETE", path + "/members/" + member + "/member").status());
      assertEquals(
          List.of(),
          http.call(mint(member), "GET", "/api/organizations/offers").map().get("offers"));
      assertEquals(204, http.call(ownerToken, "DELETE", path + "/members/ghost/member").status());
      Reply listed = http.call(ownerToken, "GET", path + "/invitations?status=outstanding");
      assertEquals(
          1, ((List<?>) java.util.Objects.requireNonNull(listed.map().get("data"))).size());
    }

    @Test
    void readsBodiesQueriesAndCookiesTheWayATenantDoes() throws InterruptedException {
      String owner = addPerson();
      Secret ownerToken = mint(owner);
      String organizationId = createOrganization(ownerToken, "Parsed");
      String path = "/api/organizations/" + organizationId;
      assertEquals(400, http.raw(ownerToken, "PATCH", path, "{").status());
      assertEquals(400, http.raw(ownerToken, "PATCH", path, "").status());
      assertEquals(200, http.raw(ownerToken, "PATCH", path, "{\"name\":\"Only\"}").status());
      Reply metadata = http.call(ownerToken, "PATCH", path, Map.of("metadata", Map.of("k", "v")));
      assertEquals("Only", metadata.map().get("name"));
      assertEquals(Map.of("k", "v"), metadata.map().get("metadata"));
      assertEquals(
          400, http.raw(ownerToken, "POST", "/api/account/sessions/revoke-others", "{").status());
      assertEquals(
          409, http.raw(ownerToken, "POST", "/api/account/sessions/revoke-others", " ").status());
      assertEquals(400, http.raw(ownerToken, "PATCH", "/api/account", "{}").status());
      assertEquals(
          400,
          http.call(ownerToken, "PATCH", "/api/account", Map.of("userMetadata", Map.of(), "x", 1))
              .status());
      for (String limit : List.of("", "Infinity", "NaN", "-5", "1000")) {
        Reply page =
            http.call(
                ownerToken,
                "GET",
                "/api/organizations?limit=" + URLEncoder.encode(limit, StandardCharsets.UTF_8));
        assertEquals(
            1, ((List<?>) java.util.Objects.requireNonNull(page.map().get("data"))).size(), limit);
      }
      for (String cursor :
          List.of(
              Base64.getEncoder().encodeToString("[]".getBytes(StandardCharsets.UTF_8)),
              Base64.getEncoder().encodeToString("{\"id\":1}".getBytes(StandardCharsets.UTF_8)),
              encodeCursor("a", "sideways"),
              "")) {
        Reply page =
            http.call(
                ownerToken,
                "GET",
                "/api/organizations?cursor=" + URLEncoder.encode(cursor, StandardCharsets.UTF_8));
        assertEquals(
            1, ((List<?>) java.util.Objects.requireNonNull(page.map().get("data"))).size());
      }
      assertEquals(404, http.get("").status());

      String person = addPerson();
      tenant.signInAs(person);
      Browser browser = new Browser();
      authorize(APP, APP_SECRET, browser);
      browser.cookie = "other=1; malformed; " + browser.cookie;
      Secret again = authorize(APP, APP_SECRET, browser);
      assertEquals(1, sessionsOf(again).size(), "the session cookie was not found among others");
      browser.cookie = "fake_tenant_session=";
      assertEquals(2, sessionsOf(authorize(APP, APP_SECRET, browser)).size());
    }

    @Test
    void normalizesTheIssuerToItsOrigin() {
      assertEquals("https://t.test", FakeTenant.builder("https://T.test:443/x").build().issuer());
      assertEquals("http://t.test", FakeTenant.builder("http://t.test:80").build().issuer());
      assertEquals("http://t.test:8080", FakeTenant.builder("http://t.test:8080").build().issuer());
      assertEquals(
          "https://t.test:8443", FakeTenant.builder("https://t.test:8443").build().issuer());
      tenant.addClient(FakeTenantClient.builder("odd").redirectUris("urn:odd", "a b").build());
    }

    @Test
    void resolvesReturnToAgainstRegisteredOrigins() throws InterruptedException {
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Resolving");
      for (String[] pair :
          List.of(
              new String[] {"https://app.test", "https://app.test/"},
              new String[] {"https://APP.test/a?b=c#d", "https://app.test/a?b=c#d"})) {
        Reply offered =
            http.call(
                ownerToken,
                "POST",
                "/api/organizations/" + organizationId + "/invitations",
                Map.of(
                    "email",
                    UUID.randomUUID() + "@example.com",
                    "role",
                    "member",
                    "return_to",
                    pair[0]));
        assertEquals(201, offered.status(), pair[0]);
        assertEquals(pair[1], asMap(offered.map().get("invitation")).get("returnTo"));
      }
      for (String refused :
          List.of(
              "ftp://app.test/",
              "mailto:a@app.test",
              "https://app.test/a b",
              "/" + "x".repeat(2048))) {
        Reply reply =
            http.call(
                ownerToken,
                "POST",
                "/api/organizations/" + organizationId + "/invitations",
                Map.of(
                    "email",
                    UUID.randomUUID() + "@example.com",
                    "role",
                    "member",
                    "return_to",
                    refused));
        assertEquals(400, reply.status(), refused);
      }
    }

    @Test
    void hidesOffersToAnUnverifiedAddressAndRefusesAnotherAccount() throws InterruptedException {
      String address = UUID.randomUUID() + "@example.com";
      Secret ownerToken = mint(addPerson());
      String organizationId = createOrganization(ownerToken, "Verified");
      Map<String, @Nullable Object> invitation =
          asMap(invite(ownerToken, organizationId, address, "member").get("invitation"));
      String unverified = addPerson(b -> b.email(address).emailVerified(false));
      Reply waiting = http.call(mint(unverified), "GET", "/api/organizations/offers");
      assertEquals(List.of(), waiting.map().get("offers"));
      assertEquals(address, waiting.map().get("unverifiedEmail"));
      String accept = "/api/organizations/offers/" + invitation.get("id") + "/accept";
      assertEquals(
          "wrong-account", http.call(mint(unverified), "POST", accept).map().get("status"));
      assertEquals(
          "wrong-account", http.call(mint(addPerson()), "POST", accept).map().get("status"));
      assertEquals(
          "invalid",
          http.call(mint(addPerson()), "POST", "/api/organizations/offers/nothing/accept")
              .map()
              .get("status"));
    }
  }
}
