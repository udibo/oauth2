package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Checking the authorization a verified credential carries. */
class AuthorizationTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  @SuppressWarnings("unchecked")
  private static Map<String, Object> claims(String json) {
    return (Map<String, Object>) Json.parse(json);
  }

  @Test
  void readsVerifiedClaims() {
    Authorization a =
        Authorization.fromClaims(
            claims(
                "{\"roles\":[\"staff\",null,2,\"staff\"],\"permissions\":[\"edit\"],"
                    + "\"org_id\":\"acme-id\",\"org_slug\":\"other-id\",\"org_roles\":[\"admin\"]}"),
            Scope.of("read", "write"));
    assertTrue(a.hasScope(Scope.of("read")));
    assertFalse(a.hasScope(Scope.of("admin")));
    assertTrue(a.hasRole("staff"));
    assertFalse(a.hasRole("admin"));
    assertTrue(a.hasOrgRole("admin"));
    assertTrue(a.can("edit"));
    assertEquals(Set.of("staff"), a.roles());
    assertTrue(a.inOrganization());
    assertTrue(a.inOrganization(OrganizationMatch.slug("other-id")));
    assertFalse(a.inOrganization(OrganizationMatch.id("other-id")));
    assertTrue(a.inOrganization(OrganizationMatch.id("acme-id")));
    assertFalse(a.inOrganization(OrganizationMatch.slug("acme-id")));
    assertThrows(UnsupportedOperationException.class, () -> a.roles().add("x"));
  }

  @Test
  void reportsTheFirstUnmetConditionInOrder() {
    Authorization a =
        Authorization.fromClaims(
            claims(
                "{\"roles\":[\"staff\"],\"permissions\":[\"edit\"],\"org_id\":\"acme\","
                    + "\"org_roles\":[\"admin\"]}"),
            null);
    RequireConditions.Builder all =
        RequireConditions.builder()
            .organization(OrganizationRequirement.is(OrganizationMatch.id("different")))
            .role("editor")
            .orgRole("moderator")
            .permission("delete");
    AuthorizationFailure org = a.unmet(all.build());
    assertEquals(
        new AuthorizationFailure.Organization(
            OrganizationRequirement.is(OrganizationMatch.id("different"))),
        org);
    assertEquals("requires organization: different", org.description());
    assertEquals(
        "requires organization: slug x",
        new AuthorizationFailure.Organization(
                OrganizationRequirement.is(OrganizationMatch.slug("x")))
            .description());
    assertEquals(
        "requires organization: an active organization",
        new AuthorizationFailure.Organization(OrganizationRequirement.any()).description());

    RequireConditions noOrg =
        RequireConditions.builder()
            .role("editor")
            .orgRole("moderator")
            .permission("delete")
            .build();
    assertEquals("requires role: editor", a.unmet(noOrg).description());
    RequireConditions orgRole =
        RequireConditions.builder()
            .organization(OrganizationRequirement.any())
            .orgRole("moderator")
            .permission("delete")
            .build();
    AuthorizationFailure missing = a.unmet(orgRole);
    assertEquals(
        new AuthorizationFailure.Missing(AuthorizationFailure.Kind.ORG_ROLE, "moderator"), missing);
    assertEquals("requires organization role: moderator", missing.description());
    assertEquals(
        "requires permission: delete",
        a.unmet(RequireConditions.builder().permission("edit", "delete").build()).description());
    assertNull(
        a.unmet(
            RequireConditions.builder()
                .organization(OrganizationRequirement.is(OrganizationMatch.id("acme")))
                .role("staff")
                .orgRole("admin")
                .permission("edit")
                .build()));
  }

  @Test
  void malformedClaimsGrantNothing() {
    for (String raw :
        List.of(
            "{\"org_slug\":\"orphan\",\"org_roles\":[\"admin\"],\"permissions\":\"edit\"}",
            "{\"org_id\":null,\"org_roles\":[\"admin\"]}",
            "{\"org_id\":123}")) {
      Authorization got = Authorization.fromClaims(claims(raw), null);
      assertNull(got.organization());
      assertFalse(got.can("edit"));
      assertFalse(got.hasOrgRole("admin"));
      assertFalse(got.hasScope(Scope.EMPTY));
      assertFalse(got.inOrganization());
      assertFalse(got.inOrganization(OrganizationMatch.id("orphan")));
      assertInstanceOf(
          AuthorizationFailure.Organization.class,
          got.unmet(
              RequireConditions.builder().organization(OrganizationRequirement.any()).build()));
    }
    Authorization none = Authorization.fromClaims(null, null);
    assertTrue(none.roles().isEmpty());
    assertNull(new OrganizationContext("o", null, Set.of()).slug());
    assertFalse(
        Authorization.fromClaims(claims("{\"org_id\":\"o\"}"), null)
            .inOrganization(OrganizationMatch.slug("o")));
  }

  @Test
  void conditionsRefuseEmptyEntries() {
    assertThrows(
        IllegalArgumentException.class, () -> RequireConditions.builder().permission("").build());
    assertThrows(
        IllegalArgumentException.class, () -> RequireConditions.builder().role("").build());
    assertThrows(
        IllegalArgumentException.class, () -> RequireConditions.builder().orgRole("").build());
    RequireConditions c = RequireConditions.builder().scope(Scope.of("a")).build();
    assertEquals(Scope.of("a"), c.scope());
    assertThrows(UnsupportedOperationException.class, () -> c.permissions().add("x"));
  }

  @Test
  void theResourceServerEnforcesConditions() throws Exception {
    Instant now = Instant.parse("2026-01-01T00:00:00Z");
    Map<String, Token<App, Member>> tokens = new HashMap<>();
    tokens.put(
        "t1",
        Token.<App, Member>builder(Secret.of("t1"), new App("app"))
            .user(new Member("u1"))
            .scope(Scope.of("records"))
            .claims(claims("{\"permissions\":[\"read\"],\"org_id\":\"acme\"}"))
            .accessTokenExpiresAt(now.plusSeconds(60))
            .build());
    ResourceServer<App, Member> server =
        ResourceServer.<App, Member>builder(tokens::get)
            .clock(Clock.fixed(now, ZoneOffset.UTC))
            .requiredScope(Scope.of("records"))
            .build();
    HttpRequest request =
        HttpRequest.builder("GET", URI.create("https://api.example/x"))
            .header("Authorization", "Bearer t1")
            .build();

    Token<App, Member> token =
        server.authenticate(
            request,
            RequireConditions.builder()
                .permission("read")
                .organization(OrganizationRequirement.any())
                .build());
    assertTrue(server.authorize(token, RequireConditions.builder().build()).can("read"));

    OAuth2Exception denied =
        assertThrows(
            OAuth2Exception.class,
            () ->
                server.authenticate(
                    request, RequireConditions.builder().permission("write").build()));
    assertSame(ErrorCode.Standard.INSUFFICIENT_PERMISSIONS, denied.code());
    assertEquals(403, denied.code().status());
    assertEquals("requires permission: write", denied.description());
    assertTrue(denied.headers().firstValue("WWW-Authenticate").isEmpty());

    OAuth2Exception scope =
        assertThrows(
            OAuth2Exception.class,
            () ->
                server.authenticate(
                    request, RequireConditions.builder().scope(Scope.of("admin")).build()));
    assertSame(ErrorCode.Standard.INSUFFICIENT_SCOPE, scope.code());
    OAuth2Exception scopeOnly =
        assertThrows(
            OAuth2Exception.class,
            () ->
                server.authorize(
                    token, RequireConditions.builder().scope(Scope.of("admin")).build()));
    assertSame(ErrorCode.Standard.INSUFFICIENT_SCOPE, scopeOnly.code());
    assertTrue(scopeOnly.headers().firstValue("WWW-Authenticate").orElseThrow().contains("admin"));
  }
}
