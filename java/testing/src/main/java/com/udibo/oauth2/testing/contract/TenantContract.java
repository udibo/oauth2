package com.udibo.oauth2.testing.contract;

import static com.udibo.oauth2.testing.contract.TenantWorld.ORGANIZATIONS_READ;
import static com.udibo.oauth2.testing.contract.TenantWorld.asList;
import static com.udibo.oauth2.testing.contract.TenantWorld.asMap;
import static com.udibo.oauth2.testing.contract.TenantWorld.encode;
import static com.udibo.oauth2.testing.contract.TenantWorld.falsy;
import static com.udibo.oauth2.testing.contract.TenantWorld.ids;
import static com.udibo.oauth2.testing.contract.TenantWorld.maps;
import static com.udibo.oauth2.testing.contract.TenantWorld.newEmail;
import static com.udibo.oauth2.testing.contract.TenantWorld.newSlug;
import static com.udibo.oauth2.testing.contract.TenantWorld.object;
import static com.udibo.oauth2.testing.contract.TenantWorld.offeredInvitation;
import static com.udibo.oauth2.testing.contract.TenantWorld.offeredMembership;
import static com.udibo.oauth2.testing.contract.TenantWorld.sorted;
import static com.udibo.oauth2.testing.contract.TenantWorld.sortedStrings;
import static com.udibo.oauth2.testing.contract.TenantWorld.string;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.testing.contract.TenantWorld.AppRole;
import com.udibo.oauth2.testing.contract.TenantWorld.KeyedRoles;
import com.udibo.oauth2.testing.contract.TenantWorld.Machines;
import com.udibo.oauth2.testing.contract.TenantWorld.Organization;
import com.udibo.oauth2.testing.contract.TenantWorld.Person;
import com.udibo.oauth2.testing.contract.TenantWorld.Reply;
import com.udibo.oauth2.testing.contract.TenantWorld.Seats;
import java.text.Collator;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The Udibo Identity tenant contract: what a tenant answers an application about its signed-in
 * people (what introspection reports, what {@code GET /api/memberships} lists, what {@code POST
 * /api/check} and {@code POST /api/check/batch} answer, the organization API under {@code
 * /api/organizations} and the account API under {@code /api/account}), and what it answers the
 * application itself: the {@code client_credentials} grant, and {@code GET /api/resource-grants}
 * under the application's own machine token.
 *
 * <p>It runs against {@code FakeTenant} and against the real identity service, so the fake an app
 * tests with answers the way the tenant it ships against does. Implement it in a test class whose
 * {@link #tenantFixture()} returns a fixture for one test. The permissions and resource type it
 * seeds are namespaced {@code contract}, so a tenant shared with other suites is safe as long as
 * nothing else uses that namespace.
 */
public interface TenantContract {
  /**
   * A tenant for one test. The suite seeds it and calls {@link TenantContractFixture#cleanup()}
   * when the test ends.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  TenantContractFixture tenantFixture() throws Exception;

  private TenantWorld world() throws Exception {
    return TenantWorld.open(tenantFixture());
  }

  // ---- introspection ----

  /**
   * Reports tenant-wide permissions and no organization for a sign-in that picked none.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "introspection: reports tenant-wide permissions and no organization for a sign-in that"
          + " picked none")
  default void introspectionReportsTenantPermissionsWithoutOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Map<String, @Nullable Object> claims = w.introspect(w.signIn(w.member).accessToken());
      assertEquals(true, claims.get("active"));
      assertEquals(w.member, claims.get("sub"));
      assertEquals(List.of("contract:tenant"), sortedStrings(claims.get("permissions")));
      assertTrue(falsy(claims.get("org_id")), "a sign-in with no organization names none");
    }
  }

  /**
   * Picks a person's only organization when the sign-in names none.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("introspection: picks a person's only organization when the sign-in names none")
  default void introspectionPicksOnlyOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Map<String, @Nullable Object> claims = w.introspect(w.signIn(w.solo).accessToken());
      assertEquals(w.other, claims.get("org_id"));
      assertEquals(List.of("contract:other"), sortedStrings(claims.get("permissions")));
    }
  }

  /**
   * Adds the picked organization and its permissions, and no other's.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("introspection: adds the picked organization and its permissions, and no other's")
  default void introspectionAddsPickedOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Map<String, @Nullable Object> claims = w.introspect(w.signIn(w.member, w.home).accessToken());
      assertEquals(w.home, claims.get("org_id"));
      assertEquals(
          List.of("contract:home", "contract:tenant"), sortedStrings(claims.get("permissions")));
    }
  }

  /**
   * Keeps a refreshed credential in the organization it was issued for.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("introspection: keeps a refreshed credential in the organization it was issued for")
  default void introspectionKeepsRefreshedOrganization() throws Exception {
    try (TenantWorld w = world()) {
      TenantContractTokens issued = w.signIn(w.member, w.other);
      w.signIn(w.member, w.home);
      Reply refreshed = w.refresh(issued.refreshToken());
      assertEquals(200, refreshed.status(), refreshed::toString);
      Map<String, @Nullable Object> claims =
          w.introspect(Secret.of(string(refreshed.get("access_token"))));
      assertEquals(w.other, claims.get("org_id"));
    }
  }

  /**
   * Stops answering for an organization once the membership ends.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("introspection: stops answering for an organization once the membership ends")
  default void introspectionStopsAfterMembershipEnds() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.signIn(w.leaver, w.home).accessToken();
      w.tenant.removeMember(w.home, w.leaver);
      Map<String, @Nullable Object> claims = w.introspect(token);
      assertTrue(falsy(claims.get("org_id")));
      assertEquals(List.of(), sortedStrings(claims.get("permissions")));
    }
  }

  // ---- GET /api/memberships ----

  /**
   * Lists the organizations the caller belongs to, and no others.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("GET /api/memberships: lists the organizations the caller belongs to, and no others")
  default void membershipsListsCallersOrganizations() throws Exception {
    try (TenantWorld w = world()) {
      Reply reply = w.call(w.signIn(w.member).accessToken(), "GET", "/api/memberships");
      assertEquals(200, reply.status(), reply::toString);
      List<Map<String, @Nullable Object>> memberships = maps(reply.get("memberships"));
      List<String> orgIds = new ArrayList<>();
      for (Map<String, @Nullable Object> membership : memberships) {
        orgIds.add(string(membership.get("org_id")));
        assertEquals(List.of("member"), membership.get("roles"));
        assertFalse(falsy(membership.get("org_slug")), "every membership names its slug");
        assertFalse(falsy(membership.get("name")), "every membership names its organization");
      }
      assertEquals(sorted(w.home, w.other), sorted(orgIds));
      assertTrue(reply.map().containsKey("cursor"));
      assertNull(reply.get("cursor"));
    }
  }

  /**
   * Refuses a caller with no bearer token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("GET /api/memberships: refuses a caller with no bearer token")
  default void membershipsRefusesNoBearer() throws Exception {
    try (TenantWorld w = world()) {
      assertEquals(401, w.call(null, "GET", "/api/memberships").status());
    }
  }

  // ---- POST /api/check ----

  /**
   * Answers the credential's own organization when no resource is named.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "POST /api/check: answers the credential's own organization when no resource is named")
  default void checkAnswersOwnOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member, w.home).accessToken(),
              "/api/check",
              Map.of("permissions", List.of("contract:home", "contract:other", "contract:tenant")));
      assertEquals(200, answer.status(), answer::toString);
      assertEquals(
          Map.of(
              "subject",
              w.member,
              "resource",
              Map.of("type", "organization", "id", w.home),
              "results",
              Map.of("contract:home", true, "contract:other", false, "contract:tenant", true)),
          answer.body());
    }
  }

  /**
   * Answers tenant scope alone, naming no resource, for a credential with no organization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "POST /api/check: answers tenant scope alone, naming no resource, for a credential with no"
          + " organization")
  default void checkAnswersTenantScopeAlone() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member).accessToken(),
              "/api/check",
              Map.of("permissions", List.of("contract:home", "contract:tenant")));
      assertEquals(
          object(
              "subject",
              w.member,
              "resource",
              null,
              "results",
              Map.of("contract:home", false, "contract:tenant", true)),
          answer.body());
    }
  }

  /**
   * Answers another organization the caller belongs to when it is named.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "POST /api/check: answers another organization the caller belongs to when it is named")
  default void checkAnswersNamedOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member, w.home).accessToken(),
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:other"),
                  "resource",
                  Map.of("type", "organization", "id", w.other)));
      assertEquals(200, answer.status(), answer::toString);
      assertEquals(Map.of("contract:other", true), answer.get("results"));
    }
  }

  /**
   * Answers an organization the caller does not belong to from tenant-wide permissions alone.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "POST /api/check: answers an organization the caller does not belong to from tenant-wide"
          + " permissions alone")
  default void checkAnswersUnjoinedOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member).accessToken(),
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:other", "contract:tenant"),
                  "resource",
                  Map.of("type", "organization", "id", w.unjoined)));
      assertEquals(200, answer.status(), answer::toString);
      assertEquals(Map.of("contract:other", false, "contract:tenant", true), answer.get("results"));
    }
  }

  /**
   * Answers an organization that does not exist as not found.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check: answers an organization that does not exist as not found")
  default void checkAnswersUnknownOrganizationNotFound() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member).accessToken(),
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:tenant"),
                  "resource",
                  Map.of("type", "organization", "id", UUID.randomUUID().toString())));
      assertEquals(404, answer.status(), answer::toString);
    }
  }

  /**
   * Answers a resource from a grant to the person and from one to their organization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "POST /api/check: answers a resource from a grant to the person and from one to their"
          + " organization")
  default void checkAnswersResourceGrants() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.signIn(w.outsider).accessToken();
      Reply direct =
          w.ask(
              token,
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:read", "contract:write"),
                  "resource",
                  Map.of("type", "contract_document", "id", "direct")));
      assertEquals(200, direct.status(), direct::toString);
      assertEquals(Map.of("contract:read", true, "contract:write", false), direct.get("results"));
      Reply shared =
          w.ask(
              token,
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:write"),
                  "resource",
                  Map.of("type", "contract_document", "id", "shared")));
      assertEquals(Map.of("contract:write", true), shared.get("results"));
    }
  }

  /**
   * Leaves organization permissions out of a resource answer.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check: leaves organization permissions out of a resource answer")
  default void checkLeavesOrganizationPermissionsOutOfResource() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member, w.home).accessToken(),
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:home", "contract:tenant"),
                  "resource",
                  Map.of("type", "contract_document", "id", "direct")));
      assertEquals(Map.of("contract:home", false, "contract:tenant", true), answer.get("results"));
    }
  }

  /**
   * Refuses a resource type the tenant has not registered.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check: refuses a resource type the tenant has not registered")
  default void checkRefusesUnregisteredType() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.member).accessToken(),
              "/api/check",
              Map.of(
                  "permissions",
                  List.of("contract:read"),
                  "resource",
                  Map.of("type", "contract_unregistered", "id", "x")));
      assertEquals(400, answer.status(), answer::toString);
    }
  }

  /**
   * Refuses a caller with no bearer token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check: refuses a caller with no bearer token")
  default void checkRefusesNoBearer() throws Exception {
    try (TenantWorld w = world()) {
      Reply reply =
          w.call(null, "POST", "/api/check", Map.of("permissions", List.of("contract:tenant")));
      assertEquals(401, reply.status());
    }
  }

  // ---- POST /api/check/batch ----

  /**
   * Answers each candidate id as /api/check would.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check/batch: answers each candidate id as /api/check would")
  default void batchAnswersEachCandidate() throws Exception {
    try (TenantWorld w = world()) {
      Reply answer =
          w.ask(
              w.signIn(w.outsider).accessToken(),
              "/api/check/batch",
              Map.of(
                  "permissions",
                  List.of("contract:read"),
                  "resource",
                  Map.of("type", "contract_document", "ids", List.of("direct", "unseen"))));
      assertEquals(200, answer.status(), answer::toString);
      assertEquals(
          Map.of(
              "subject",
              w.outsider,
              "resource",
              Map.of("type", "contract_document"),
              "results",
              Map.of(
                  "direct",
                  Map.of("contract:read", true),
                  "unseen",
                  Map.of("contract:read", false))),
          answer.body());
    }
  }

  /**
   * Refuses more than a hundred candidates.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("POST /api/check/batch: refuses more than a hundred candidates")
  default void batchRefusesTooManyCandidates() throws Exception {
    try (TenantWorld w = world()) {
      List<String> ids = new ArrayList<>();
      for (int i = 0; i < 101; i++) {
        ids.add("id-" + i);
      }
      Reply answer =
          w.ask(
              w.signIn(w.outsider).accessToken(),
              "/api/check/batch",
              Map.of(
                  "permissions",
                  List.of("contract:read"),
                  "resource",
                  Map.of("type", "contract_document", "ids", ids)));
      assertEquals(400, answer.status(), answer::toString);
    }
  }

  // ---- the organization API ----

  /**
   * Creates an organization its creator owns.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: creates an organization its creator owns")
  default void organizationsCreatesOwnedOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Person creator = w.person();
      String slug = newSlug();
      Reply created =
          w.call(
              creator.token(),
              "POST",
              "/api/organizations",
              Map.of("name", "Contract Created", "slug", slug));
      assertEquals(201, created.status(), created::toString);
      assertEquals(slug, created.get("slug"));
      assertEquals("Contract Created", created.get("name"));
      String id = string(created.get("id"));
      Reply listed = w.call(creator.token(), "GET", "/api/organizations");
      assertEquals(200, listed.status(), listed::toString);
      assertEquals(List.of(id), ids(listed.get("data")));
      assertEquals(
          List.of(
              Map.of(
                  "org_id",
                  id,
                  "org_slug",
                  slug,
                  "name",
                  "Contract Created",
                  "roles",
                  List.of("owner"))),
          w.membershipsOf(creator.token()));
    }
  }

  /**
   * Refuses a slug another organization holds.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: refuses a slug another organization holds")
  default void organizationsRefusesTakenSlug() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Reply reply =
          w.call(
              s.outsider.token(),
              "POST",
              "/api/organizations",
              Map.of("name", "Contract Taken", "slug", s.organization.slug()));
      assertEquals(409, reply.status(), reply::toString);
    }
  }

  /**
   * Refuses a slug that is not lowercase letters, numbers and single hyphens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: refuses a slug that is not lowercase letters, numbers and single"
          + " hyphens")
  default void organizationsRefusesMalformedSlug() throws Exception {
    try (TenantWorld w = world()) {
      Reply reply =
          w.call(
              w.person().token(),
              "POST",
              "/api/organizations",
              Map.of("name", "Contract Shouting", "slug", "Contract--Shouting"));
      assertEquals(400, reply.status(), reply::toString);
    }
  }

  /**
   * Lets a member of any tier read the organization and its members, and no cache keep them.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: lets a member of any tier read the organization and its members,"
          + " and no cache keep them")
  default void organizationsMembersReadOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Person owner = w.person();
      Person admin = w.person();
      Person member = w.person();
      Organization organization = w.createOrganization(owner.token());
      w.seat(owner.token(), organization.id(), admin, "admin");
      w.seat(owner.token(), organization.id(), member, "member");
      Reply read = w.call(member.token(), "GET", "/api/organizations/" + organization.id());
      assertEquals(200, read.status(), read::toString);
      assertEquals(organization.id(), read.get("id"));
      assertEquals(organization.slug(), read.get("slug"));
      assertTrue(read.cacheControl().contains("no-store"), read.cacheControl());
      Reply members = w.membersOf(member.token(), organization.id());
      assertEquals(200, members.status(), members::toString);
      assertTrue(members.cacheControl().contains("no-store"), members.cacheControl());
      List<String> seated = new ArrayList<>();
      @Nullable Object memberEmail = null;
      for (Map<String, @Nullable Object> row : maps(members.get("data"))) {
        seated.add(row.get("userId") + ":" + row.get("role"));
        assertFalse(falsy(row.get("id")), "every member row names its grant");
        assertFalse(falsy(row.get("name")), "every member row names its person");
        assertFalse(falsy(row.get("acceptedAt")), "a member row is an accepted grant");
        if (member.id().equals(row.get("userId"))) {
          memberEmail = row.get("email");
        }
      }
      assertEquals(
          sorted(admin.id() + ":admin", member.id() + ":member", owner.id() + ":owner"),
          sorted(seated));
      assertTrue(falsy(members.get("hasMore")));
      assertEquals(member.email(), memberEmail);
    }
  }

  /**
   * Answers a non-member, an unknown id and a malformed id with the same 404.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: answers a non-member, an unknown id and a malformed id with the same"
          + " 404")
  default void organizationsAnswersSame404() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Reply outsider =
          w.call(s.outsider.token(), "GET", "/api/organizations/" + s.organization.id());
      Reply unknown = w.call(s.owner.token(), "GET", "/api/organizations/" + UUID.randomUUID());
      Reply malformed = w.call(s.owner.token(), "GET", "/api/organizations/not-an-organization");
      assertEquals(
          List.of(404, 404, 404), List.of(outsider.status(), unknown.status(), malformed.status()));
      assertEquals(outsider.get("detail"), unknown.get("detail"));
      assertEquals(unknown.get("detail"), malformed.get("detail"));
      assertEquals(404, w.membersOf(s.outsider.token(), s.organization.id()).status());
    }
  }

  /**
   * Lets an owner or admin rename the organization and a plain member not.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: lets an owner or admin rename the organization and a plain member"
          + " not")
  default void organizationsRenameByManagerOnly() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String path = "/api/organizations/" + s.organization.id();
      Reply renamed = w.call(s.admin.token(), "PATCH", path, Map.of("name", "Contract Renamed"));
      assertEquals(200, renamed.status(), renamed::toString);
      assertEquals("Contract Renamed", renamed.get("name"));
      assertEquals(s.organization.slug(), renamed.get("slug"));
      for (Person caller : List.of(s.member, s.outsider)) {
        Reply refused = w.call(caller.token(), "PATCH", path, Map.of("name", "Contract Hijacked"));
        assertEquals(404, refused.status(), refused::toString);
      }
    }
  }

  /**
   * Lists the membership tiers an invitation may offer, to a manager only.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: lists the membership tiers an invitation may offer, to a manager"
          + " only")
  default void organizationsListsTiersToManager() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String path = "/api/organizations/" + s.organization.id() + "/member-roles";
      Reply roles = w.call(s.admin.token(), "GET", path);
      assertEquals(200, roles.status(), roles::toString);
      assertEquals(
          List.of(
              Map.of("slug", "owner", "name", "Owner"),
              Map.of("slug", "admin", "name", "Admin"),
              Map.of("slug", "member", "name", "Member")),
          roles.list().subList(0, 3));
      assertEquals(404, w.call(s.member.token(), "GET", path).status());
    }
  }

  /**
   * Offers an existing person a pending membership that confers nothing until they accept it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: offers an existing person a pending membership that confers nothing"
          + " until they accept it")
  default void organizationsOffersPendingMembership() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Person invitee = w.person();
      Reply offered = w.invite(s.admin.token(), s.organization.id(), invitee.email(), "member");
      assertEquals(201, offered.status(), offered::toString);
      String offerId = offeredMembership(offered);
      Map<String, @Nullable Object> membership = asMap(offered.get("membership"));
      assertEquals("member", membership.get("role"));
      assertTrue(membership.containsKey("acceptedAt"));
      assertNull(membership.get("acceptedAt"));
      assertEquals(List.of(), w.membershipsOf(invitee.token()));
      assertFalse(
          w.memberRows(s.admin.token(), s.organization.id()).stream()
              .anyMatch(row -> invitee.id().equals(row.get("userId"))),
          "a pending grant is not a member");

      Reply waiting = w.offers(invitee.token());
      Reply current = w.call(s.owner.token(), "GET", "/api/organizations/" + s.organization.id());
      assertEquals(
          object(
              "offers",
              List.of(
                  Map.of(
                      "id",
                      offerId,
                      "organizationName",
                      string(current.get("name")),
                      "roleName",
                      "Member")),
              "unverifiedEmail",
              null),
          waiting.body());

      Map<String, @Nullable Object> accepted = w.accept(invitee.token(), offerId);
      assertEquals("accepted", accepted.get("status"));
      Map<String, @Nullable Object> joined = asMap(accepted.get("membership"));
      assertEquals(s.organization.id(), joined.get("organizationId"));
      assertEquals("member", joined.get("role"));
      List<@Nullable Object> roles = new ArrayList<>();
      for (Map<String, @Nullable Object> entry : w.membershipsOf(invitee.token())) {
        roles.add(entry.get("roles"));
      }
      assertEquals(List.of(List.of("member")), roles);
      assertTrue(
          w.memberRows(s.admin.token(), s.organization.id()).stream()
              .anyMatch(row -> invitee.id().equals(row.get("userId"))));
    }
  }

  /**
   * Answers an offer the caller cannot accept as invalid, and leaves it unspent.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: answers an offer the caller cannot accept as invalid, and leaves it"
          + " unspent")
  default void organizationsInvalidOfferLeftUnspent() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Person invitee = w.person();
      String offerId =
          offeredMembership(
              w.invite(s.owner.token(), s.organization.id(), invitee.email(), "member"));
      assertEquals("invalid", w.acceptStatus(s.outsider.token(), offerId));
      assertEquals("invalid", w.acceptStatus(s.outsider.token(), "not-an-offer"));
      assertEquals("accepted", w.acceptStatus(invitee.token(), offerId));
    }
  }

  /**
   * Refuses a second offer of a role an address already holds or was offered.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: refuses a second offer of a role an address already holds or was"
          + " offered")
  default void organizationsRefusesSecondOffer() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String stranger = newEmail();
      assertEquals(
          201, w.invite(s.admin.token(), s.organization.id(), stranger, "member").status());
      assertEquals(
          409, w.invite(s.admin.token(), s.organization.id(), stranger, "member").status());
      assertEquals(
          409, w.invite(s.admin.token(), s.organization.id(), s.member.email(), "member").status());
    }
  }

  /**
   * Keeps the owner tier to owners.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: keeps the owner tier to owners")
  default void organizationsKeepsOwnerTierToOwners() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      assertEquals(
          403, w.invite(s.admin.token(), s.organization.id(), newEmail(), "owner").status());
      Reply revoked =
          w.call(
              s.admin.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/members/" + s.owner.id() + "/owner");
      assertEquals(403, revoked.status(), revoked::toString);
    }
  }

  /**
   * Refuses a plain member every manager action with the 404 a stranger gets, and changes nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: refuses a plain member every manager action with the 404 a stranger"
          + " gets, and changes nothing")
  default void organizationsRefusesPlainMemberManagerActions() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String pendingId =
          offeredInvitation(w.invite(s.admin.token(), s.organization.id(), newEmail(), "member"));
      String base = "/api/organizations/" + s.organization.id();
      List<List<String>> actions =
          List.of(
              List.of("DELETE", base + "/members/" + s.admin.id() + "/admin"),
              List.of("DELETE", base + "/invitations/" + pendingId),
              List.of("GET", base + "/invitations"));
      for (List<String> action : actions) {
        Reply byMember = w.call(s.member.token(), action.get(0), action.get(1));
        Reply byStranger = w.call(s.outsider.token(), action.get(0), action.get(1));
        assertEquals(
            List.of(404, 404),
            List.of(byMember.status(), byStranger.status()),
            String.join(" ", action));
        assertEquals(byStranger.get("detail"), byMember.get("detail"));
      }
      assertTrue(
          w.memberRows(s.owner.token(), s.organization.id()).stream()
              .anyMatch(
                  row -> s.admin.id().equals(row.get("userId")) && "admin".equals(row.get("role"))),
          "a plain member revoked a manager's tier");
      assertTrue(
          w.invitationIdsOf(s.admin.token(), s.organization.id()).contains(pendingId),
          "a plain member withdrew an invitation");
    }
  }

  /**
   * Keeps a manager's actions to the organization the path names.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: keeps a manager's actions to the organization the path names")
  default void organizationsKeepsManagerToPathOrganization() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String base = "/api/organizations/" + s.organization.id();
      assertEquals(
          404,
          w.call(s.owner.token(), "DELETE", base + "/invitations/" + s.rivalInvitationId).status());
      assertEquals(
          404,
          w.call(s.owner.token(), "DELETE", base + "/members/" + s.rivalMember.id() + "/member")
              .status());
      assertFalse(
          w.invitationIdsOf(s.owner.token(), s.organization.id()).contains(s.rivalInvitationId),
          "one organization's invitations listed another's");
      String rivalBase = "/api/organizations/" + s.rivalOrganization.id();
      List<List<String>> actions =
          List.of(
              List.of("DELETE", rivalBase + "/invitations/" + s.rivalInvitationId),
              List.of("DELETE", rivalBase + "/members/" + s.rivalMember.id() + "/member"),
              List.of("GET", rivalBase + "/invitations"));
      for (List<String> action : actions) {
        assertEquals(
            404,
            w.call(s.owner.token(), action.get(0), action.get(1)).status(),
            String.join(" ", action));
      }
      assertTrue(
          w.invitationIdsOf(s.rival.token(), s.rivalOrganization.id())
              .contains(s.rivalInvitationId),
          "another organization's manager withdrew this invitation");
      assertTrue(
          w.memberRows(s.rival.token(), s.rivalOrganization.id()).stream()
              .anyMatch(row -> s.rivalMember.id().equals(row.get("userId"))),
          "another organization's manager revoked this member");
    }
  }

  /**
   * Refuses an invitation from a plain member as it refuses a stranger.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: refuses an invitation from a plain member as it refuses a stranger")
  default void organizationsRefusesInvitationFromPlainMember() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      assertEquals(
          404, w.invite(s.member.token(), s.organization.id(), newEmail(), "member").status());
    }
  }

  /**
   * Refuses a role the tenant has not defined.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: refuses a role the tenant has not defined")
  default void organizationsRefusesUndefinedRole() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      assertEquals(
          400,
          w.invite(s.admin.token(), s.organization.id(), newEmail(), "contract-undefined-role")
              .status());
    }
  }

  /**
   * Refuses a return_to on an origin with no registered redirect URI.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: refuses a return_to on an origin with no registered redirect URI")
  default void organizationsRefusesUnregisteredReturnTo() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Reply reply =
          w.call(
              s.admin.token(),
              "POST",
              "/api/organizations/" + s.organization.id() + "/invitations",
              Map.of(
                  "email",
                  newEmail(),
                  "role",
                  "member",
                  "return_to",
                  "https://unregistered.example/welcome"));
      assertEquals(400, reply.status(), reply::toString);
    }
  }

  /**
   * Invites an address with no account, lowercased, for its verified holder to accept later.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: invites an address with no account, lowercased, for its verified"
          + " holder to accept later")
  default void organizationsInvitesAddressWithoutAccount() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String address = newEmail();
      Reply offered =
          w.invite(
              s.admin.token(), s.organization.id(), address.toUpperCase(Locale.ROOT), "member");
      assertEquals(201, offered.status(), offered::toString);
      String invitationId = offeredInvitation(offered);
      assertEquals(address, asMap(offered.get("invitation")).get("email"));
      Reply listed =
          w.call(
              s.admin.token(),
              "GET",
              "/api/organizations/" + s.organization.id() + "/invitations?status=outstanding");
      assertEquals(200, listed.status(), listed::toString);
      assertTrue(ids(listed.get("data")).contains(invitationId));

      Person holder = w.person(TenantContractProfile.withEmail(address));
      assertEquals(List.of(invitationId), ids(w.offers(holder.token()).get("offers")));
      Map<String, @Nullable Object> accepted = w.accept(holder.token(), invitationId);
      assertEquals("accepted", accepted.get("status"));
      assertEquals(s.organization.id(), asMap(accepted.get("membership")).get("organizationId"));
      List<@Nullable Object> orgIds = new ArrayList<>();
      for (Map<String, @Nullable Object> entry : w.membershipsOf(holder.token())) {
        orgIds.add(entry.get("org_id"));
      }
      assertEquals(List.of(s.organization.id()), orgIds);
    }
  }

  /**
   * Hides an invitation from its address's unverified holder and names the address instead.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: hides an invitation from its address's unverified holder and names"
          + " the address instead")
  default void organizationsHidesInvitationFromUnverifiedHolder() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String address = newEmail();
      String invitationId =
          offeredInvitation(w.invite(s.admin.token(), s.organization.id(), address, "member"));
      Person holder = w.person(new TenantContractProfile(address, false, true));
      assertEquals(
          Map.of("offers", List.of(), "unverifiedEmail", address), w.offers(holder.token()).body());
      assertEquals("wrong-account", w.acceptStatus(holder.token(), invitationId));
    }
  }

  /**
   * Converts an invitation only for the address it names.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: converts an invitation only for the address it names")
  default void organizationsConvertsOnlyForNamedAddress() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String invitationId =
          offeredInvitation(w.invite(s.admin.token(), s.organization.id(), newEmail(), "member"));
      assertEquals("wrong-account", w.acceptStatus(w.person().token(), invitationId));
    }
  }

  /**
   * Withdraws an invitation so that it can no longer be accepted.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: withdraws an invitation so that it can no longer be accepted")
  default void organizationsWithdrawsInvitation() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      String address = newEmail();
      String invitationId =
          offeredInvitation(w.invite(s.admin.token(), s.organization.id(), address, "member"));
      Reply withdrawn =
          w.call(
              s.admin.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/invitations/" + invitationId);
      assertEquals(204, withdrawn.status(), withdrawn::toString);
      assertFalse(w.invitationIdsOf(s.admin.token(), s.organization.id()).contains(invitationId));
      Person holder = w.person(TenantContractProfile.withEmail(address));
      assertEquals("invalid", w.acceptStatus(holder.token(), invitationId));
    }
  }

  /**
   * Ends a member's access when a manager revokes their tier.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: ends a member's access when a manager revokes their tier")
  default void organizationsRevokingTierEndsAccess() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Person leaver = w.person();
      w.seat(s.admin.token(), s.organization.id(), leaver, "member");
      String path =
          "/api/organizations/" + s.organization.id() + "/members/" + leaver.id() + "/member";
      assertEquals(204, w.call(s.admin.token(), "DELETE", path).status());
      assertEquals(List.of(), w.membershipsOf(leaver.token()));
      assertEquals(
          404, w.call(leaver.token(), "GET", "/api/organizations/" + s.organization.id()).status());
      assertEquals(404, w.call(s.admin.token(), "DELETE", path).status());
    }
  }

  /**
   * Never leaves an organization without an owner.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: never leaves an organization without an owner")
  default void organizationsNeverWithoutOwner() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Reply reply =
          w.call(
              s.owner.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/members/" + s.owner.id() + "/owner");
      assertEquals(409, reply.status(), reply::toString);
    }
  }

  /**
   * Deletes an organization for its owner alone, and not while it holds a grant.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the organization API: deletes an organization for its owner alone, and not while it holds"
          + " a grant")
  default void organizationsDeletesForOwnerAlone() throws Exception {
    try (TenantWorld w = world()) {
      Seats s = w.seats();
      Organization doomed = w.createOrganization(s.owner.token());
      w.seat(s.owner.token(), doomed.id(), s.admin, "admin");
      w.seat(s.owner.token(), doomed.id(), s.member, "member");
      String doomedPath = "/api/organizations/" + doomed.id();
      assertEquals(403, w.call(s.admin.token(), "DELETE", doomedPath).status());
      assertEquals(404, w.call(s.member.token(), "DELETE", doomedPath).status());

      Organization holding = w.createOrganization(s.owner.token());
      w.tenant.grant(
          "contract_document",
          "held-" + holding.id(),
          TenantContractSubjectType.ORGANIZATION,
          holding.id(),
          List.of("contract:read"));
      assertEquals(
          409, w.call(s.owner.token(), "DELETE", "/api/organizations/" + holding.id()).status());

      assertEquals(204, w.call(s.owner.token(), "DELETE", doomedPath).status());
      assertEquals(404, w.call(s.member.token(), "GET", doomedPath).status());
      assertFalse(
          w.membershipsOf(s.member.token()).stream()
              .anyMatch(entry -> doomed.id().equals(entry.get("org_id"))));
    }
  }

  /**
   * Refuses a caller with no bearer token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the organization API: refuses a caller with no bearer token")
  default void organizationsRefusesNoBearer() throws Exception {
    try (TenantWorld w = world()) {
      assertEquals(401, w.call(null, "GET", "/api/organizations").status());
    }
  }

  // ---- member-roles narrowed to a product's permission keys ----

  private static String naming(List<String> keys) {
    List<String> pairs = new ArrayList<>();
    for (String key : keys) {
      pairs.add("permission=" + encode(key));
    }
    return "?" + String.join("&", pairs);
  }

  private static List<String> manyKeys() {
    List<String> keys = new ArrayList<>();
    for (int i = 0; i < 501; i++) {
      keys.add("k" + i);
    }
    return keys;
  }

  private static Map<String, @Nullable Object> refusal(Reply reply) {
    assertEquals(400, reply.status(), reply::toString);
    Object fieldErrors = reply.get("fieldErrors");
    return fieldErrors == null ? Map.of() : asMap(fieldErrors);
  }

  /** What the member-roles cases expect an empty key to be refused with. */
  private static Map<String, String> emptyKeyRefusal() {
    return Map.of("permission", "Name a permission key in every permission parameter");
  }

  /** What the member-roles cases expect too many keys to be refused with. */
  private static Map<String, String> tooManyKeysRefusal() {
    return Map.of(
        "permission", "Name at most 500 permission keys, as many as a tenant may register");
  }

  /**
   * Lists every tenant-wide role when no permission key is named.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: lists every tenant-wide role when no"
          + " permission key is named")
  default void memberRolesListsEveryRoleUnfiltered() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      assertEquals(sorted(r.all()), r.offered(""));
    }
  }

  /**
   * Offers each product on a shared tenant only the roles conferring one of its keys, and a mixed
   * role to both.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: offers each product on a shared"
          + " tenant only the roles conferring one of its keys, and a mixed role to both")
  default void memberRolesNarrowsToProductKeys() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      assertEquals(
          sorted(r.projectLead, r.portalOwner),
          r.offered(naming(List.of(r.projectsRead, r.projectsWrite))));
      assertEquals(List.of(r.projectLead), r.offered(naming(List.of(r.projectsWrite))));
      assertEquals(
          sorted(r.reportEditor, r.portalOwner), r.offered(naming(List.of(r.reportsEdit))));
    }
  }

  /**
   * Matches nothing for a key nobody registered or a comma-joined value, without refusing the read.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: matches nothing for a key nobody"
          + " registered or a comma-joined value, without refusing the read")
  default void memberRolesMatchesNothingForUnknownKeys() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      assertEquals(List.of(), r.offered(naming(List.of("contract-unknown-" + r.run + ":read"))));
      assertEquals(List.of(), r.offered(naming(List.of(r.projectsRead + "," + r.reportsEdit))));
    }
  }

  /**
   * Stops matching a role on a key the tenant deregistered, while its live keys still match it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: stops matching a role on a key the"
          + " tenant deregistered, while its live keys still match it")
  default void memberRolesStopsMatchingDeregisteredKey() throws Exception {
    try (TenantWorld w = world()) {
      assumeTrue(
          w.tenant.deregistersPermissions(), "the fixture cannot deregister a permission key");
      KeyedRoles r = w.keyedRoles();
      assertEquals(List.of(r.archivist), r.offered(naming(List.of(r.archiveRead))));
      w.tenant.deregisterPermission(r.archiveRead);
      assertEquals(List.of(), r.offered(naming(List.of(r.archiveRead))));
      assertEquals(List.of(r.archivist), r.offered(naming(List.of(r.archiveWrite))));
      assertTrue(r.offered("").contains(r.archivist), "the unfiltered list still names the role");
    }
  }

  /**
   * Refuses an empty key, bare or beside a named one, rather than reading it as no filter.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: refuses an empty key, bare or beside a"
          + " named one, rather than reading it as no filter")
  default void memberRolesRefusesEmptyKey() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      for (String query :
          List.of(
              "?permission=",
              "?permission",
              "?permission=" + encode(r.projectsRead) + "&permission=")) {
        assertEquals(emptyKeyRefusal(), refusal(r.memberRoles(query, null)), query);
      }
    }
  }

  /**
   * Refuses more keys than a tenant may register, and accepts exactly that many.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: refuses more keys than a tenant may"
          + " register, and accepts exactly that many")
  default void memberRolesBoundsKeyCount() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      List<String> keys = manyKeys();
      assertEquals(tooManyKeysRefusal(), refusal(r.memberRoles(naming(keys), null)));
      List<String> withEmpty = new ArrayList<>(keys);
      withEmpty.set(0, "");
      assertEquals(
          tooManyKeysRefusal(),
          refusal(r.memberRoles(naming(withEmpty), null)),
          "the key count is checked before an empty key");
      assertEquals(List.of(), r.offered(naming(keys.subList(0, 500))));
    }
  }

  /**
   * Refuses a plain member with the same 404 before looking at the keys.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "member-roles narrowed to a product's permission keys: refuses a plain member with the same"
          + " 404 before looking at the keys")
  default void memberRolesRefusesPlainMemberFirst() throws Exception {
    try (TenantWorld w = world()) {
      KeyedRoles r = w.keyedRoles();
      Secret member = w.seats().member.token();
      Reply unfiltered = r.memberRoles("", member);
      assertEquals(404, unfiltered.status(), unfiltered::toString);
      for (String query :
          List.of(naming(List.of(r.projectsRead)), "?permission=", naming(manyKeys()))) {
        Reply refused = r.memberRoles(query, member);
        assertEquals(404, refused.status(), query);
        assertEquals(unfiltered.body(), refused.body(), query);
      }
    }
  }

  // ---- application roles a manager grants a member ----

  /**
   * Names a tenant-wide role in member-roles by the id a grant takes, and no built-in tier by any.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: names a tenant-wide role in member-roles by"
          + " the id a grant takes, and no built-in tier by any")
  default void appRolesNamedById() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      assertFalse(a.slug().isEmpty(), "the role is listed by its slug");
      assertFalse(a.name().isEmpty(), "the role is listed by its name");
      Seats s = w.seats();
      Reply listed =
          w.call(
              s.owner.token(),
              "GET",
              "/api/organizations/" + s.organization.id() + "/member-roles");
      TenantWorld.assertBuiltInTiersHaveNoId(listed);
    }
  }

  /**
   * Grants an accepted member a role that counts inside the organization only.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: grants an accepted member a role that counts"
          + " inside the organization only")
  default void appRolesGrantCountsInsideOrganizationOnly() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      Seats s = w.seats();
      Person member = w.seated();
      w.seat(s.rival.token(), s.rivalOrganization.id(), member, "member");
      assertFalse(w.holds(member.token(), s.organization.id()));
      Reply granted = w.grantRole(s.admin.token(), member.id());
      assertEquals(201, granted.status(), granted::toString);
      assertEquals(member.id(), granted.get("subjectId"));
      assertEquals(a.id(), granted.get("roleId"));
      assertTrue(granted.map().containsKey("builtInRole"));
      assertNull(granted.get("builtInRole"));
      assertEquals("organization", granted.get("scopeType"));
      assertEquals(s.organization.id(), granted.get("scopeId"));
      assertEquals(true, granted.get("created"));
      assertTrue(w.holds(member.token(), s.organization.id()));
      assertFalse(
          w.holds(member.token(), null), "a role held in an organization answered at tenant scope");
      assertFalse(
          w.holds(member.token(), s.rivalOrganization.id()),
          "a role held in one organization answered for another it belongs to");
      assertEquals(
          List.of(
              object(
                  "id",
                  a.id(),
                  "builtInRole",
                  null,
                  "organizationId",
                  null,
                  "slug",
                  a.slug(),
                  "name",
                  a.name(),
                  "permissions",
                  List.of(TenantWorld.APP_PERMISSION))),
          w.heldBy(member.id()));
      Reply again = w.grantRole(s.owner.token(), member.id());
      assertEquals(201, again.status(), again::toString);
      assertEquals(granted.get("id"), again.get("id"));
      assertEquals(false, again.get("created"));
      assertEquals(1, w.heldBy(member.id()).size());
    }
  }

  /**
   * Revokes a role, after which the permission stops answering and the role is not found.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: revokes a role, after which the permission"
          + " stops answering and the role is not found")
  default void appRolesRevoke() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      Seats s = w.seats();
      Person member = w.seated();
      assertEquals(201, w.grantRole(s.admin.token(), member.id()).status());
      String path = w.rolesPath(member.id(), s.organization.id()) + "/" + a.id();
      assertEquals(204, w.call(s.admin.token(), "DELETE", path).status());
      assertFalse(w.holds(member.token(), s.organization.id()));
      assertEquals(List.of(), w.heldBy(member.id()));
      assertEquals(404, w.call(s.admin.token(), "DELETE", path).status());
    }
  }

  /**
   * Refuses a plain member and a stranger every verb with the 404 an unknown organization gets, and
   * changes nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: refuses a plain member and a stranger every"
          + " verb with the 404 an unknown organization gets, and changes nothing")
  default void appRolesRefusesBelowManager() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      Seats s = w.seats();
      Person member = w.seated();
      assertEquals(201, w.grantRole(s.admin.token(), member.id()).status());
      String unknown = UUID.randomUUID().toString();
      for (String method : List.of("GET", "POST", "DELETE")) {
        @Nullable Object body = "POST".equals(method) ? Map.of("roleId", a.id()) : null;
        String suffix = "DELETE".equals(method) ? "/" + a.id() : "";
        Reply onUnknown =
            w.call(s.owner.token(), method, w.rolesPath(member.id(), unknown) + suffix, body);
        assertEquals(404, onUnknown.status(), method + " on an unknown id");
        for (Person caller : List.of(s.member, s.outsider)) {
          Reply refused =
              w.call(
                  caller.token(),
                  method,
                  w.rolesPath(member.id(), s.organization.id()) + suffix,
                  body);
          assertEquals(404, refused.status(), method + " below the manager tier");
          assertEquals(onUnknown.get("detail"), refused.get("detail"));
        }
      }
      assertTrue(
          w.holds(member.token(), s.organization.id()), "a refused revoke took the role away");
    }
  }

  /**
   * Answers a pending member, a non-member and an unknown user with one 404, granting nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: answers a pending member, a non-member and an"
          + " unknown user with one 404, granting nothing")
  default void appRolesAnswersNonMembersWithOne404() throws Exception {
    try (TenantWorld w = world()) {
      w.appRole();
      Seats s = w.seats();
      Person pending = w.person();
      String offerId =
          offeredMembership(
              w.invite(s.admin.token(), s.organization.id(), pending.email(), "member"));
      Set<@Nullable Object> details = new HashSet<>();
      for (String userId : List.of(pending.id(), s.outsider.id(), UUID.randomUUID().toString())) {
        Reply read = w.call(s.admin.token(), "GET", w.rolesPath(userId, s.organization.id()));
        Reply granted = w.grantRole(s.admin.token(), userId);
        assertEquals(List.of(404, 404), List.of(read.status(), granted.status()), userId);
        details.add(read.get("detail"));
        details.add(granted.get("detail"));
      }
      assertEquals(1, details.size(), details::toString);
      assertEquals("accepted", w.acceptStatus(pending.token(), offerId));
      assertEquals(List.of(), w.heldBy(pending.id()));
      assertFalse(w.holds(pending.token(), s.organization.id()));
    }
  }

  /**
   * Refuses a role the tenant does not know with 404, and a grant that names no role with 400.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: refuses a role the tenant does not know with"
          + " 404, and a grant that names no role with 400")
  default void appRolesRefusesUnknownOrUnnamedRole() throws Exception {
    try (TenantWorld w = world()) {
      w.appRole();
      Seats s = w.seats();
      Person member = w.seated();
      Reply unknown =
          w.grantRole(
              s.admin.token(), member.id(), UUID.randomUUID().toString(), s.organization.id());
      assertEquals(404, unknown.status(), unknown::toString);
      Reply unnamed =
          w.call(s.admin.token(), "POST", w.rolesPath(member.id(), s.organization.id()), Map.of());
      assertEquals(400, unnamed.status(), unnamed::toString);
      assertEquals(List.of(), w.heldBy(member.id()));
    }
  }

  /**
   * Refuses a manager revoking a built-in role they do not hold there, and answers any other name
   * with 404.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: refuses a manager revoking a built-in role they"
          + " do not hold there, and answers any other name with 404")
  default void appRolesRefusesBuiltInRevokeThroughRoles() throws Exception {
    try (TenantWorld w = world()) {
      w.appRole();
      Seats s = w.seats();
      Person member = w.seated();
      String base = w.rolesPath(member.id(), s.organization.id());
      assertEquals(403, w.call(s.admin.token(), "DELETE", base + "/owner").status());
      assertEquals(
          403,
          w.call(s.owner.token(), "DELETE", base + "/member").status(),
          "an owner membership is not a built-in role held there");
      assertEquals(404, w.call(s.owner.token(), "DELETE", base + "/not-a-role").status());
    }
  }

  /**
   * Ends the roles and open offers a person's last membership carried, so rejoining restores
   * nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: ends the roles and open offers a person's last"
          + " membership carried, so rejoining restores nothing")
  default void appRolesEndWithLastMembership() throws Exception {
    try (TenantWorld w = world()) {
      w.appRole();
      Seats s = w.seats();
      String address = newEmail();
      String invitationId =
          offeredInvitation(w.invite(s.owner.token(), s.organization.id(), address, "admin"));
      Person leaver = w.person(TenantContractProfile.withEmail(address));
      w.seat(s.owner.token(), s.organization.id(), leaver, "member");
      String ownerOffer =
          offeredMembership(w.invite(s.owner.token(), s.organization.id(), address, "owner"));
      assertEquals(201, w.grantRole(s.admin.token(), leaver.id()).status());
      assertEquals(sorted(invitationId, ownerOffer), w.offerIdsOf(leaver.token()));

      Reply revoked =
          w.call(
              s.admin.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/members/" + leaver.id() + "/member");
      assertEquals(204, revoked.status(), revoked::toString);
      assertEquals(List.of(), w.offerIdsOf(leaver.token()));
      assertFalse(
          w.invitationIdsOf(s.owner.token(), s.organization.id()).contains(invitationId),
          "an invitation to the leaver's address outlived their membership");
      assertEquals(
          404,
          w.call(s.admin.token(), "GET", w.rolesPath(leaver.id(), s.organization.id())).status());

      w.seat(s.owner.token(), s.organization.id(), leaver, "member");
      assertEquals(List.of(), w.heldBy(leaver.id()));
      assertFalse(
          w.holds(leaver.token(), s.organization.id()),
          "rejoining restored a role the last membership carried");
    }
  }

  /**
   * Keeps a role revoke and a membership's end to the person and organization they name.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: keeps a role revoke and a membership's end to"
          + " the person and organization they name")
  default void appRolesKeepRevokeToNamedPersonAndOrganization() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      Seats s = w.seats();
      String address = newEmail();
      String elsewhere =
          offeredInvitation(w.invite(s.rival.token(), s.rivalOrganization.id(), address, "member"));
      Person leaver = w.person(TenantContractProfile.withEmail(address));
      w.seat(s.owner.token(), s.organization.id(), leaver, "member");
      Person bystander = w.seated();
      w.seat(s.rival.token(), s.rivalOrganization.id(), bystander, "member");
      for (String userId : List.of(leaver.id(), bystander.id())) {
        assertEquals(201, w.grantRole(s.admin.token(), userId).status());
      }
      assertEquals(
          201,
          w.grantRole(s.rival.token(), bystander.id(), a.id(), s.rivalOrganization.id()).status());

      Reply revoked =
          w.call(
              s.admin.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/members/" + leaver.id() + "/member");
      assertEquals(204, revoked.status(), revoked::toString);
      assertEquals(
          List.of(a.id()),
          ids(w.heldBy(bystander.id())),
          "one person's membership ending took another's role");
      assertTrue(
          w.invitationIdsOf(s.rival.token(), s.rivalOrganization.id()).contains(elsewhere),
          "a membership ending here withdrew an invitation elsewhere");

      String path = w.rolesPath(bystander.id(), s.organization.id()) + "/" + a.id();
      for (int status : List.of(204, 404)) {
        assertEquals(status, w.call(s.admin.token(), "DELETE", path).status());
      }
      assertEquals(
          List.of(a.id()),
          ids(w.heldBy(bystander.id(), s.rival.token(), s.rivalOrganization.id())),
          "a revoke here took the role held in another organization");
    }
  }

  /**
   * Withdraws only the offer named from someone who is not a member.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: withdraws only the offer named from someone who"
          + " is not a member")
  default void appRolesWithdrawsOnlyNamedOffer() throws Exception {
    try (TenantWorld w = world()) {
      w.appRole();
      Seats s = w.seats();
      Person invitee = w.person();
      List<String> offers = new ArrayList<>();
      for (String role : List.of("member", "admin")) {
        offers.add(
            offeredMembership(
                w.invite(s.owner.token(), s.organization.id(), invitee.email(), role)));
      }
      Reply withdrawn =
          w.call(
              s.owner.token(),
              "DELETE",
              "/api/organizations/" + s.organization.id() + "/members/" + invitee.id() + "/member");
      assertEquals(204, withdrawn.status(), withdrawn::toString);
      assertEquals(List.of(offers.get(1)), w.offerIdsOf(invitee.token()));
    }
  }

  /**
   * Ends nothing while the person keeps another accepted role there.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "application roles a manager grants a member: ends nothing while the person keeps another"
          + " accepted role there")
  default void appRolesEndNothingWhileAnotherTierRemains() throws Exception {
    try (TenantWorld w = world()) {
      AppRole a = w.appRole();
      Seats s = w.seats();
      Person stayer = w.seated();
      w.seat(s.owner.token(), s.organization.id(), stayer, "admin");
      String ownerOffer =
          offeredMembership(
              w.invite(s.owner.token(), s.organization.id(), stayer.email(), "owner"));
      assertEquals(201, w.grantRole(s.owner.token(), stayer.id()).status());
      String base = "/api/organizations/" + s.organization.id() + "/members/" + stayer.id();
      assertEquals(204, w.call(s.owner.token(), "DELETE", base + "/member").status());
      assertEquals(List.of(a.id()), ids(w.heldBy(stayer.id())));
      assertTrue(w.holds(stayer.token(), s.organization.id()));
      assertEquals(List.of(ownerOffer), w.offerIdsOf(stayer.token()));

      assertEquals(204, w.call(s.owner.token(), "DELETE", base + "/owner").status());
      assertEquals(List.of(), w.offerIdsOf(stayer.token()));
      assertTrue(
          w.holds(stayer.token(), s.organization.id()), "withdrawing a pending offer ended a role");
    }
  }

  // ---- the account API ----

  /**
   * Answers a new person's own metadata bucket, empty, and no cache keeps it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account API: answers a new person's own metadata bucket, empty, and no cache keeps it")
  default void accountAnswersEmptyBucket() throws Exception {
    try (TenantWorld w = world()) {
      Reply reply = w.call(w.person().token(), "GET", "/api/account");
      assertEquals(200, reply.status(), reply::toString);
      assertEquals(Map.of("userMetadata", Map.of()), reply.body());
      assertTrue(reply.cacheControl().contains("no-store"), reply.cacheControl());
    }
  }

  /**
   * Merges a patch shallowly, deleting keys set to null and keeping keys it does not name.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account API: merges a patch shallowly, deleting keys set to null and keeping keys it"
          + " does not name")
  default void accountMergesShallowly() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.person().token();
      Reply first =
          w.call(
              token,
              "PATCH",
              "/api/account",
              Map.of(
                  "userMetadata",
                  Map.of("theme", "dark", "locale", "en", "nested", Map.of("a", 1L))));
      assertEquals(200, first.status(), first::toString);
      assertEquals(
          Map.of(
              "userMetadata", Map.of("theme", "dark", "locale", "en", "nested", Map.of("a", 1L))),
          first.body());
      Reply second =
          w.call(
              token,
              "PATCH",
              "/api/account",
              Map.of("userMetadata", object("locale", null, "nested", Map.of("b", 2L))));
      assertEquals(
          Map.of("userMetadata", Map.of("theme", "dark", "nested", Map.of("b", 2L))),
          second.body());
      assertEquals(second.body(), w.call(token, "GET", "/api/account").body());
    }
  }

  /**
   * Refuses anything but a userMetadata object.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account API: refuses anything but a userMetadata object")
  default void accountRefusesAnythingButUserMetadata() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.person().token();
      for (Map<String, Object> body :
          List.<Map<String, Object>>of(
              Map.of(),
              Map.of("userMetadata", List.of("dark")),
              Map.of("userMetadata", Map.of(), "metadata", Map.of("role", "admin")))) {
        assertEquals(400, w.call(token, "PATCH", "/api/account", body).status(), body::toString);
      }
    }
  }

  private static Map<String, Object> nested(int levels) {
    return levels <= 1 ? Map.of("leaf", true) : Map.of("next", nested(levels - 1));
  }

  /**
   * Keeps the bucket to eight levels of nesting.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account API: keeps the bucket to eight levels of nesting")
  default void accountBoundsNesting() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.person().token();
      assertEquals(
          200, w.call(token, "PATCH", "/api/account", Map.of("userMetadata", nested(8))).status());
      assertEquals(
          400, w.call(token, "PATCH", "/api/account", Map.of("userMetadata", nested(9))).status());
    }
  }

  /**
   * Measures the metadata limit in UTF-8 bytes and preserves the bucket on refusal.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account API: measures the metadata limit in UTF-8 bytes and preserves the bucket on"
          + " refusal")
  default void accountMeasuresUtf8Bytes() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.person().token();
      String notes = "界".repeat(6 * 1024);
      assertEquals(
          400,
          w.call(token, "PATCH", "/api/account", Map.of("userMetadata", Map.of("notes", notes)))
              .status());
      assertEquals(Map.of("userMetadata", Map.of()), w.call(token, "GET", "/api/account").body());
    }
  }

  /**
   * Keeps the merged bucket to sixteen kilobytes, however small each patch is.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account API: keeps the merged bucket to sixteen kilobytes, however small each patch is")
  default void accountBoundsMergedBucket() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.person().token();
      String half = "x".repeat(9 * 1024);
      assertEquals(
          200,
          w.call(token, "PATCH", "/api/account", Map.of("userMetadata", Map.of("first", half)))
              .status());
      assertEquals(
          400,
          w.call(token, "PATCH", "/api/account", Map.of("userMetadata", Map.of("second", half)))
              .status());
      assertEquals(
          Map.of("userMetadata", Map.of("first", half)),
          w.call(token, "GET", "/api/account").body());
    }
  }

  /**
   * Refuses a caller with no bearer token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account API: refuses a caller with no bearer token")
  default void accountRefusesNoBearer() throws Exception {
    try (TenantWorld w = world()) {
      assertEquals(401, w.call(null, "GET", "/api/account").status());
    }
  }

  // ---- the account sessions API ----

  /**
   * Lists every sign-in as a session, the credential's own first.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: lists every sign-in as a session, the credential's own first")
  default void sessionsListsEverySignIn() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens first = w.signIn(id);
      TenantContractTokens second = w.signIn(id);
      List<Map<String, @Nullable Object>> listed = w.sessionsOf(second.accessToken());
      assertEquals(2, listed.size());
      String listedFirst = string(listed.get(0).get("id"));
      String listedSecond = string(listed.get(1).get("id"));
      assertEquals(List.of(listedFirst), TenantWorld.currentOf(listed));
      assertEquals(
          List.of("createdAt", "current", "id", "ipAddress", "lastActiveAt", "userAgent"),
          List.copyOf(new TreeSet<>(listed.get(0).keySet())));
      List<Map<String, @Nullable Object>> fromFirst = w.sessionsOf(first.accessToken());
      assertEquals(sorted(ids(listed)), sorted(ids(fromFirst)));
      assertEquals(List.of(listedSecond), TenantWorld.currentOf(fromFirst));
    }
  }

  /**
   * Leaves an earlier sign-in's credential live when another browser signs in.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: leaves an earlier sign-in's credential live when another browser"
          + " signs in")
  default void sessionsLeaveEarlierCredentialLive() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens first = w.signIn(id);
      TenantContractTokens second = w.signIn(id);
      assertTrue(w.active(first.accessToken()));
      assertTrue(w.active(second.accessToken()));
      List<Map<String, @Nullable Object>> fromFirst = w.sessionsOf(first.accessToken());
      List<Map<String, @Nullable Object>> fromSecond = w.sessionsOf(second.accessToken());
      assertEquals(2, fromFirst.size());
      assertEquals(1, TenantWorld.currentOf(fromFirst).size());
      assertNotEquals(
          TenantWorld.currentOf(fromFirst).get(0),
          TenantWorld.currentOf(fromSecond).get(0),
          "two browsers' sign-ins shared one login session");
    }
  }

  /**
   * Keeps a refreshed credential on the session it was issued from.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: keeps a refreshed credential on the session it was issued from")
  default void sessionsKeepRefreshedCredential() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens first = w.signIn(id);
      w.signIn(id);
      List<String> issuedFrom = TenantWorld.currentOf(w.sessionsOf(first.accessToken()));
      Reply refreshed = w.refresh(first.refreshToken());
      assertEquals(200, refreshed.status(), refreshed::toString);
      assertEquals(
          issuedFrom,
          TenantWorld.currentOf(w.sessionsOf(Secret.of(string(refreshed.get("access_token"))))));
    }
  }

  /**
   * Refuses to end the caller's own session.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account sessions API: refuses to end the caller's own session")
  default void sessionsRefuseEndingOwn() throws Exception {
    try (TenantWorld w = world()) {
      Secret token = w.signIn(w.newUser()).accessToken();
      String own = TenantWorld.currentOf(w.sessionsOf(token)).get(0);
      Reply reply = w.call(token, "DELETE", "/api/account/sessions/" + own);
      assertEquals(409, reply.status(), reply::toString);
      assertEquals("current_session", reply.get("reason"));
    }
  }

  /**
   * Ends another of the caller's sessions and every token issued from it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: ends another of the caller's sessions and every token issued from"
          + " it")
  default void sessionsEndAnother() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens other = w.signIn(id);
      TenantContractTokens current = w.signIn(id);
      String otherSession = TenantWorld.currentOf(w.sessionsOf(other.accessToken())).get(0);
      Reply ended =
          w.call(current.accessToken(), "DELETE", "/api/account/sessions/" + otherSession);
      assertEquals(204, ended.status(), ended::toString);
      assertFalse(w.active(other.accessToken()));
      assertEquals(400, w.refresh(other.refreshToken()).status());
      assertEquals(List.of(true), TenantWorld.currentFlags(w.sessionsOf(current.accessToken())));
    }
  }

  /**
   * Answers another person's session, an unknown id and a malformed id with 404.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: answers another person's session, an unknown id and a malformed"
          + " id with 404")
  default void sessionsAnswerForeignIdsWith404() throws Exception {
    try (TenantWorld w = world()) {
      Person caller = w.person();
      Person stranger = w.person();
      String theirs = TenantWorld.currentOf(w.sessionsOf(stranger.token())).get(0);
      for (String sessionId : List.of(theirs, UUID.randomUUID().toString(), "not-a-session")) {
        assertEquals(
            404,
            w.call(caller.token(), "DELETE", "/api/account/sessions/" + sessionId).status(),
            sessionId);
      }
      assertEquals(1, w.sessionsOf(stranger.token()).size());
    }
  }

  /**
   * Ends every other session and keeps the caller's.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account sessions API: ends every other session and keeps the caller's")
  default void sessionsRevokeOthers() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens first = w.signIn(id);
      w.signIn(id);
      TenantContractTokens kept = w.signIn(id);
      Reply reply = w.call(kept.accessToken(), "POST", "/api/account/sessions/revoke-others");
      assertEquals(200, reply.status(), reply::toString);
      assertEquals(Map.of("revoked", 2L), reply.body());
      assertEquals(List.of(true), TenantWorld.currentFlags(w.sessionsOf(kept.accessToken())));
      assertFalse(w.active(first.accessToken()));
    }
  }

  /**
   * Ends a login session when a token issued from it is revoked.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: ends a login session when a token issued from it is revoked")
  default void sessionsEndOnRevocation() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens revoked = w.signIn(id);
      TenantContractTokens kept = w.signIn(id);
      String endpoint = w.revocationEndpoint;
      assertNotNull(endpoint, "the tenant advertises no revocation endpoint");
      Reply response =
          w.post(
              endpoint,
              w.clientAuth(),
              TenantWorld.fields(
                  "token", revoked.refreshToken().expose(), "token_type_hint", "refresh_token"));
      assertEquals(200, response.status(), response::toString);
      assertFalse(w.active(revoked.accessToken()));
      assertEquals(List.of(true), TenantWorld.currentFlags(w.sessionsOf(kept.accessToken())));
    }
  }

  /**
   * Revokes a login session's earlier credential when the same browser signs in again.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the account sessions API: revokes a login session's earlier credential when the same"
          + " browser signs in again")
  default void sessionsSameBrowserRevokesEarlierCredential() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.newUser();
      TenantContractTokens first = w.signIn(id);
      TenantContractTokens again =
          w.tenant.signIn(id, null, TenantContractSignInOptions.SAME_BROWSER);
      assertFalse(w.active(first.accessToken()));
      assertEquals(400, w.refresh(first.refreshToken()).status());
      assertTrue(w.active(again.accessToken()));
      assertEquals(List.of(true), TenantWorld.currentFlags(w.sessionsOf(again.accessToken())));
    }
  }

  /**
   * Refuses a body that names anything.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the account sessions API: refuses a body that names anything")
  default void sessionsRevokeOthersRefusesBody() throws Exception {
    try (TenantWorld w = world()) {
      Person caller = w.person();
      Reply reply =
          w.call(
              caller.token(),
              "POST",
              "/api/account/sessions/revoke-others",
              Map.of("userId", caller.id()));
      assertEquals(400, reply.status(), reply::toString);
    }
  }

  // ---- the linked accounts API ----

  /**
   * Lists a person's linked accounts and whether they have a password.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the linked accounts API: lists a person's linked accounts and whether they have a password")
  default void linkedAccountsLists() throws Exception {
    try (TenantWorld w = world()) {
      Person caller = w.person();
      String email = newEmail();
      String linked = w.tenant.linkAccount(caller.id(), "github", email);
      Map<String, @Nullable Object> body = w.linkedOf(caller.token());
      assertEquals(true, body.get("hasPassword"));
      asList(body.get("connectable"));
      List<Map<String, @Nullable Object>> identities = maps(body.get("identities"));
      assertEquals(1, identities.size());
      Map<String, @Nullable Object> identity = identities.get(0);
      assertEquals(linked, identity.get("id"));
      assertEquals("github", identity.get("provider"));
      assertEquals(email, identity.get("email"));
      assertFalse(falsy(identity.get("displayName")), "a linked account names its provider");
      assertFalse(falsy(identity.get("createdAt")), "a linked account says when it was linked");
    }
  }

  /**
   * Disconnects a linked account while a password remains.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the linked accounts API: disconnects a linked account while a password remains")
  default void linkedAccountsDisconnects() throws Exception {
    try (TenantWorld w = world()) {
      Person caller = w.person();
      String linked = w.tenant.linkAccount(caller.id(), "github", null);
      assertEquals(
          204, w.call(caller.token(), "DELETE", "/api/account/linked-accounts/" + linked).status());
      assertEquals(List.of(), w.linkedOf(caller.token()).get("identities"));
    }
  }

  /**
   * Refuses to disconnect a person's last way to sign in.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("the linked accounts API: refuses to disconnect a person's last way to sign in")
  default void linkedAccountsKeepLastMethod() throws Exception {
    try (TenantWorld w = world()) {
      String id = w.tenant.addUser(List.of(), new TenantContractProfile(newEmail(), true, false));
      String linked = w.tenant.linkAccount(id, "github", null);
      Secret token = w.signIn(id).accessToken();
      assertEquals(false, w.linkedOf(token).get("hasPassword"));
      Reply reply = w.call(token, "DELETE", "/api/account/linked-accounts/" + linked);
      assertEquals(409, reply.status(), reply::toString);
      assertEquals("last_method", reply.get("reason"));
      assertEquals(List.of(linked), ids(w.linkedOf(token).get("identities")));
    }
  }

  /**
   * Answers another person's linked account, an unknown id and a malformed id with 404.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "the linked accounts API: answers another person's linked account, an unknown id and a"
          + " malformed id with 404")
  default void linkedAccountsAnswerForeignIdsWith404() throws Exception {
    try (TenantWorld w = world()) {
      Person caller = w.person();
      Person stranger = w.person();
      String theirs = w.tenant.linkAccount(stranger.id(), "github", null);
      for (String identityId : List.of(theirs, UUID.randomUUID().toString(), "not-an-id")) {
        assertEquals(
            404,
            w.call(caller.token(), "DELETE", "/api/account/linked-accounts/" + identityId).status(),
            identityId);
      }
      assertEquals(List.of(theirs), ids(w.linkedOf(stranger.token()).get("identities")));
    }
  }

  // ---- client credentials and the resource-grants API ----

  /**
   * Issues a machine token with no refresh token, naming no person and no organization.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: issues a machine token with no refresh"
          + " token, naming no person and no organization")
  default void machineTokenNamesNoPerson() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply issued = w.machineToken(m.reader, ORGANIZATIONS_READ);
      assertEquals(200, issued.status(), issued::toString);
      assertEquals("Bearer", issued.get("token_type"));
      String accessToken = string(issued.get("access_token"));
      assertFalse(
          issued.map().containsKey("refresh_token"), "a machine token has no refresh token");
      Map<String, @Nullable Object> claims =
          w.introspectWith(TenantWorld.basic(m.reader), Secret.of(accessToken));
      assertEquals(true, claims.get("active"));
      assertEquals(m.reader.id(), claims.get("client_id"));
      assertEquals(ORGANIZATIONS_READ, claims.get("scope"));
      assertTrue(falsy(claims.get("sub")), "a machine token names no person");
      assertTrue(falsy(claims.get("username")), "a machine token names no person");
      assertTrue(falsy(claims.get("org_id")), "a machine token belongs to no organization");
      assertEquals(List.of(), sortedStrings(claims.get("permissions")));
    }
  }

  /**
   * Answers another application introspecting a machine token that it is inactive.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: answers another application introspecting"
          + " a machine token that it is inactive")
  default void machineTokenInactiveToAnotherApplication() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      assertEquals(
          Map.of("active", false),
          w.introspectWith(TenantWorld.basic(m.unassigned), m.readerToken));
    }
  }

  /**
   * Refuses the grant to a public application, which has no secret to authenticate with.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: refuses the grant to a public application,"
          + " which has no secret to authenticate with")
  default void machineTokenRefusedToPublicApplication() throws Exception {
    try (TenantWorld w = world()) {
      w.machines();
      TenantContractClient open =
          w.tenant.addMachineClient(
              new TenantContractMachineClientOptions(
                  List.of(ORGANIZATIONS_READ), List.of(), false));
      assertNull(open.secret(), "a public application is issued no secret");
      Reply refused = w.machineToken(open, ORGANIZATIONS_READ);
      assertEquals(401, refused.status(), refused::toString);
      assertEquals("invalid_client", refused.get("error"));
      assertTrue(falsy(refused.get("access_token")));
    }
  }

  /**
   * Refuses the grant to an application not registered for it, and refuses a machine token an OIDC
   * scope or one outside its allowlist.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: refuses the grant to an application not"
          + " registered for it, and refuses a machine token an OIDC scope or one outside its"
          + " allowlist")
  default void machineTokenRefusesUnregisteredGrantAndScopes() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply interactive = w.machineToken(w.tenant.client(), ORGANIZATIONS_READ);
      assertEquals(400, interactive.status(), interactive::toString);
      assertEquals("unauthorized_client", interactive.get("error"));
      for (String scope : List.of("openid", ORGANIZATIONS_READ + " identity:organizations:write")) {
        Reply refused = w.machineToken(m.reader, scope);
        assertEquals(400, refused.status(), scope);
        assertEquals("invalid_scope", refused.get("error"), scope);
      }
    }
  }

  /**
   * Accepts organization_id on the refresh_token grant alone.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: accepts organization_id on the"
          + " refresh_token grant alone")
  default void machineTokenRefusesOrganizationId() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply reply =
          w.post(
              w.tokenEndpoint,
              TenantWorld.basic(m.reader),
              TenantWorld.fields(
                  "grant_type",
                  "client_credentials",
                  "scope",
                  ORGANIZATIONS_READ,
                  "organization_id",
                  w.home));
      assertEquals(400, reply.status(), reply::toString);
      assertEquals("invalid_request", reply.get("error"));
    }
  }

  /**
   * Refuses a machine token wherever the tenant answers for a person.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: refuses a machine token wherever the tenant"
          + " answers for a person")
  default void machineTokenRefusedWherePersonAnswered() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply checked =
          w.ask(m.readerToken, "/api/check", Map.of("permissions", List.of("contract:tenant")));
      assertEquals(403, checked.status(), checked::toString);
      assertEquals("machine_token", checked.get("reason"));
      Reply batch =
          w.ask(
              m.readerToken,
              "/api/check/batch",
              Map.of(
                  "permissions",
                  List.of("contract:read"),
                  "resource",
                  Map.of("type", "contract_document", "ids", List.of("direct"))));
      assertEquals(403, batch.status(), batch::toString);
      assertEquals("machine_token", batch.get("reason"));
      for (String path : List.of("/api/memberships", "/api/account")) {
        Reply reply = w.call(m.readerToken, "GET", path);
        assertEquals(403, reply.status(), path);
        assertEquals("machine_token", reply.get("reason"), path);
      }
      assertEquals(403, w.call(m.readerToken, "GET", "/api/organizations").status());
      Reply userinfo =
          w.send(
              "GET",
              java.net.URI.create(m.userinfoEndpoint),
              "Bearer " + m.readerToken.expose(),
              null,
              null);
      assertEquals(401, userinfo.status(), userinfo::toString);
    }
  }

  /**
   * Lists who holds a grant on a resource, roles named, and an empty list where nobody does.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: lists who holds a grant on a resource,"
          + " roles named, and an empty list where nobody does")
  default void resourceGrantsListsHolders() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply direct = w.grantsOn(m.readerToken, TenantWorld.DIRECT);
      assertEquals(200, direct.status(), direct::toString);
      assertTrue(direct.cacheControl().contains("no-store"), direct.cacheControl());
      assertEquals(Map.of("type", "contract_document", "id", "direct"), direct.get("resource"));
      List<Map<String, @Nullable Object>> grants = maps(direct.get("grants"));
      assertEquals(1, grants.size());
      Map<String, @Nullable Object> held = grants.get(0);
      assertEquals(
          List.of(
              "builtInRole",
              "id",
              "roleId",
              "roleName",
              "roleSlug",
              "subjectActive",
              "subjectId",
              "subjectName",
              "subjectRole",
              "subjectType"),
          List.copyOf(new TreeSet<>(held.keySet())));
      assertEquals("user", held.get("subjectType"));
      assertEquals(w.outsider, held.get("subjectId"));
      assertNull(held.get("subjectRole"));
      assertEquals(true, held.get("subjectActive"));
      assertFalse(falsy(held.get("subjectName")), "a grant names its holder");
      assertFalse(falsy(held.get("id")), "a grant has an id");
      assertFalse(falsy(held.get("roleId")), "a grant names its role");
      assertFalse(falsy(held.get("roleSlug")), "a grant names its role's slug");
      assertFalse(falsy(held.get("roleName")), "a grant names its role's name");
      assertNull(held.get("builtInRole"));

      Reply shared = w.grantsOn(m.readerToken, "type=contract_document&id=shared");
      assertEquals(200, shared.status(), shared::toString);
      List<List<@Nullable Object>> holders = new ArrayList<>();
      for (Map<String, @Nullable Object> grant : maps(shared.get("grants"))) {
        holders.add(java.util.Arrays.asList(grant.get("subjectType"), grant.get("subjectId")));
      }
      assertEquals(List.of(List.of("organization", w.home)), holders);

      Reply nobody =
          w.grantsOn(m.readerToken, "type=contract_document&id=nobody-" + UUID.randomUUID());
      assertEquals(200, nobody.status(), nobody::toString);
      assertEquals(List.of(), nobody.get("grants"));
    }
  }

  /**
   * Lists the grants on one resource in role-name order.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: lists the grants on one resource in"
          + " role-name order")
  default void resourceGrantsInRoleNameOrder() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Reply ranked = w.grantsOn(m.readerToken, TenantWorld.RANKED);
      assertEquals(200, ranked.status(), ranked::toString);
      List<String> subjects = new ArrayList<>();
      List<String> names = new ArrayList<>();
      for (Map<String, @Nullable Object> grant : maps(ranked.get("grants"))) {
        subjects.add(string(grant.get("subjectId")));
        names.add(string(grant.get("roleName")));
      }
      assertEquals(sorted(w.member, w.outsider, w.leaver, w.solo, w.home), sorted(subjects));
      assertEquals(
          names.size(), new HashSet<>(names).size(), "each grant confers a role of its own");
      List<String> ordered = new ArrayList<>(names);
      ordered.sort(Collator.getInstance(Locale.ENGLISH));
      assertEquals(ordered, names);
    }
  }

  /**
   * Hides the listing from a machine token without the permission or the scope, and refuses a
   * person's token and no token.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: hides the listing from a machine token"
          + " without the permission or the scope, and refuses a person's token and no token")
  default void resourceGrantsHiddenWithoutPermissionOrScope() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      Secret withoutPermission = w.issuedTo(m.unassigned, ORGANIZATIONS_READ);
      assertEquals(404, w.grantsOn(withoutPermission, TenantWorld.DIRECT).status());
      Secret withoutScope = w.issuedTo(m.reader, null);
      assertEquals(404, w.grantsOn(withoutScope, TenantWorld.DIRECT).status());
      Reply person = w.grantsOn(w.signIn(w.member).accessToken(), TenantWorld.DIRECT);
      assertEquals(403, person.status(), person::toString);
      assertEquals("user_token", person.get("reason"));
      assertEquals(401, w.grantsOn(null, TenantWorld.DIRECT).status());
    }
  }

  private static List<String> refusedFields(Reply reply) {
    return List.copyOf(refusal(reply).keySet());
  }

  /**
   * Refuses a resource type the tenant has not registered, and a resource missing its id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: refuses a resource type the tenant has not"
          + " registered, and a resource missing its id")
  default void resourceGrantsRefusesUnregisteredTypeAndMissingId() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      assertEquals(
          List.of("type"),
          refusedFields(w.grantsOn(m.readerToken, "type=contract_unregistered&id=direct")));
      assertEquals(
          List.of("resource"), refusedFields(w.grantsOn(m.readerToken, "type=contract_document")));
    }
  }

  /**
   * Bounds the type to 64 characters and the id to 255, refusing ASCII control characters and no
   * other.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "client credentials and the resource-grants API: bounds the type to 64 characters and the id"
          + " to 255, refusing ASCII control characters and no other")
  default void resourceGrantsBoundsTypeAndId() throws Exception {
    try (TenantWorld w = world()) {
      Machines m = w.machines();
      assertEquals(
          List.of("resource"),
          refusedFields(w.grantsOn(m.readerToken, "type=" + "t".repeat(65) + "&id=direct")));
      assertEquals(
          List.of("type"),
          refusedFields(w.grantsOn(m.readerToken, "type=" + "t".repeat(64) + "&id=direct")));
      assertEquals(
          List.of("resource"), refusedFields(w.grantsOn(m.readerToken, idQuery("i".repeat(256)))));
      Reply widest = w.grantsOn(m.readerToken, idQuery("i".repeat(255)));
      assertEquals(200, widest.status(), widest::toString);
      assertEquals(List.of(), widest.get("grants"));
      assertEquals(
          List.of("resource"), refusedFields(w.grantsOn(m.readerToken, idQuery("tab\there"))));
      Reply unicode = w.grantsOn(m.readerToken, idQuery("next\u0085line"));
      assertEquals(200, unicode.status(), unicode::toString);
      assertEquals(List.of(), unicode.get("grants"));
    }
  }

  private static String idQuery(String id) {
    return "type=contract_document&id=" + encode(id);
  }
}
