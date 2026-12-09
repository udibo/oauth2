package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * One tenant contract case's tenant: the fixture, its metadata, the people and organizations every
 * case starts with, the seeds only some cases need, and the requests the cases send.
 */
final class TenantWorld implements AutoCloseable {
  static final String ORGANIZATIONS_READ = "identity:organizations:read";
  private static final HttpLimits LIMITS = new HttpLimits(Duration.ofSeconds(30), 16 << 20);

  /** An answer from the tenant, its JSON body parsed. */
  record Reply(int status, HttpHeaders headers, @Nullable Object body) {
    Map<String, @Nullable Object> map() {
      return asMap(body);
    }

    List<@Nullable Object> list() {
      return asList(body);
    }

    @Nullable Object get(String name) {
      return body instanceof Map<?, ?> fields ? fields.get(name) : null;
    }

    String cacheControl() {
      return headers.first("Cache-Control").orElse("");
    }

    @Override
    public String toString() {
      return status + " " + Json.write(body);
    }
  }

  /** A person the organization and account cases add, signed in once. */
  record Person(String id, String email, Secret token) {}

  /** An organization as the organization API answers it. */
  record Organization(String id, String slug, String name) {}

  final TenantContractFixture tenant;
  private final HttpTransport transport;
  final String tokenEndpoint;
  final String introspectionEndpoint;
  final @Nullable String revocationEndpoint;
  final String member;
  final String outsider;
  final String leaver;
  final String solo;
  final String home;
  final String other;
  final String unjoined;

  private TenantWorld(TenantContractFixture tenant) throws Exception {
    this.tenant = tenant;
    this.transport = tenant.transport();
    Map<String, @Nullable Object> metadata =
        send("GET", url("/.well-known/oauth-authorization-server"), null, null, null).map();
    tokenEndpoint = string(metadata.get("token_endpoint"));
    introspectionEndpoint = string(metadata.get("introspection_endpoint"));
    revocationEndpoint = metadata.get("revocation_endpoint") instanceof String s ? s : null;
    member = tenant.addUser(List.of("contract:tenant"), TenantContractProfile.defaults());
    outsider = tenant.addUser(List.of(), TenantContractProfile.defaults());
    leaver = tenant.addUser(List.of(), TenantContractProfile.defaults());
    solo = tenant.addUser(List.of(), TenantContractProfile.defaults());
    home = tenant.addOrganization();
    other = tenant.addOrganization();
    unjoined = tenant.addOrganization();
    tenant.addMember(home, member, List.of("contract:home"));
    tenant.addMember(other, member, List.of("contract:other"));
    tenant.addMember(home, outsider, List.of());
    tenant.addMember(home, leaver, List.of("contract:home"));
    tenant.addMember(other, solo, List.of("contract:other"));
    tenant.grant(
        "contract_document",
        "direct",
        TenantContractSubjectType.USER,
        outsider,
        List.of("contract:read"));
    tenant.grant(
        "contract_document",
        "shared",
        TenantContractSubjectType.ORGANIZATION,
        home,
        List.of("contract:write"));
  }

  /**
   * Seeds the fixture's tenant with what every case starts with. Cleans the fixture up when seeding
   * fails.
   */
  static TenantWorld open(TenantContractFixture tenant) throws Exception {
    try {
      return new TenantWorld(tenant);
    } catch (Exception | Error e) {
      try {
        tenant.cleanup();
      } catch (Exception suppressed) {
        e.addSuppressed(suppressed);
      }
      throw e;
    }
  }

  /** Cleans the fixture up, reporting a checked failure as a test error. */
  @Override
  public void close() {
    try {
      tenant.cleanup();
    } catch (RuntimeException e) {
      throw e;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("interrupted while cleaning the tenant up", e);
    } catch (Exception e) {
      throw new IllegalStateException("the tenant fixture's cleanup failed", e);
    }
  }

  // ---- requests ----

  URI url(String path) {
    return URI.create(stripSlash(tenant.issuer()) + path);
  }

  private static String stripSlash(String issuer) {
    return issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
  }

  Reply send(
      String method,
      URI uri,
      @Nullable String authorization,
      @Nullable String contentType,
      @Nullable String body)
      throws Exception {
    HttpRequest.Builder request = HttpRequest.builder(method, uri);
    if (authorization != null) {
      request.header("Authorization", authorization);
    }
    if (contentType != null) {
      request.header("Content-Type", contentType);
    }
    if (body != null) {
      request.body(body);
    }
    HttpResponse response = transport.send(request.build(), LIMITS);
    String text = response.bodyText();
    return new Reply(
        response.status(), response.headers(), text.isEmpty() ? null : Json.parse(text));
  }

  Reply call(@Nullable Secret accessToken, String method, String path) throws Exception {
    return call(accessToken, method, path, null);
  }

  Reply call(@Nullable Secret accessToken, String method, String path, @Nullable Object body)
      throws Exception {
    return send(
        method,
        url(path),
        accessToken == null ? null : "Bearer " + accessToken.expose(),
        body == null ? null : "application/json",
        body == null ? null : Json.write(body));
  }

  Reply post(String endpoint, @Nullable String authorization, Map<String, String> fields)
      throws Exception {
    return send(
        "POST",
        URI.create(endpoint),
        authorization,
        "application/x-www-form-urlencoded",
        form(fields));
  }

  String clientAuth() {
    return basic(tenant.client());
  }

  Map<String, @Nullable Object> introspect(Secret accessToken) throws Exception {
    return introspectWith(clientAuth(), accessToken);
  }

  Map<String, @Nullable Object> introspectWith(String authorization, Secret accessToken)
      throws Exception {
    Reply reply = post(introspectionEndpoint, authorization, fields("token", accessToken.expose()));
    assertEquals(200, reply.status(), reply::toString);
    return reply.map();
  }

  boolean active(Secret accessToken) throws Exception {
    return Boolean.TRUE.equals(introspect(accessToken).get("active"));
  }

  Reply ask(Secret accessToken, String path, Object body) throws Exception {
    return call(accessToken, "POST", path, body);
  }

  Reply refresh(Secret refreshToken) throws Exception {
    return post(
        tokenEndpoint,
        clientAuth(),
        fields("grant_type", "refresh_token", "refresh_token", refreshToken.expose()));
  }

  TenantContractTokens signIn(String userId) throws Exception {
    return tenant.signIn(userId, null, TenantContractSignInOptions.NEW_BROWSER);
  }

  TenantContractTokens signIn(String userId, String organizationId) throws Exception {
    return tenant.signIn(userId, organizationId, TenantContractSignInOptions.NEW_BROWSER);
  }

  // ---- people and organizations ----

  static String newEmail() {
    return "contract-" + UUID.randomUUID() + "@example.com";
  }

  static String newSlug() {
    return "contract-" + UUID.randomUUID().toString().substring(0, 13);
  }

  String newUser() throws Exception {
    return tenant.addUser(List.of(), TenantContractProfile.withEmail(newEmail()));
  }

  Person person() throws Exception {
    return person(TenantContractProfile.defaults());
  }

  Person person(TenantContractProfile profile) throws Exception {
    String email = profile.email() == null ? newEmail() : profile.email();
    String id =
        tenant.addUser(
            List.of(),
            new TenantContractProfile(email, profile.emailVerified(), profile.password()));
    return new Person(id, email, signIn(id).accessToken());
  }

  List<Map<String, @Nullable Object>> membershipsOf(Secret accessToken) throws Exception {
    Reply reply = call(accessToken, "GET", "/api/memberships");
    assertEquals(200, reply.status(), reply::toString);
    return maps(reply.get("memberships"));
  }

  Organization createOrganization(Secret accessToken) throws Exception {
    String slug = newSlug();
    Reply reply =
        call(
            accessToken,
            "POST",
            "/api/organizations",
            object("name", "Contract " + slug, "slug", slug));
    assertEquals(201, reply.status(), reply::toString);
    return organization(reply);
  }

  static Organization organization(Reply reply) {
    return new Organization(
        string(reply.get("id")), string(reply.get("slug")), string(reply.get("name")));
  }

  Reply invite(Secret accessToken, String organizationId, String email, String role)
      throws Exception {
    return call(
        accessToken,
        "POST",
        "/api/organizations/" + organizationId + "/invitations",
        object("email", email, "role", role));
  }

  /** The id of the pending membership an invitation offered an existing person. */
  static String offeredMembership(Reply offered) {
    assertEquals("membership", offered.get("status"), offered::toString);
    return string(asMap(offered.get("membership")).get("id"));
  }

  /** The id of the invitation an invitation offered an address with no account. */
  static String offeredInvitation(Reply offered) {
    assertEquals("invitation", offered.get("status"), offered::toString);
    return string(asMap(offered.get("invitation")).get("id"));
  }

  Map<String, @Nullable Object> accept(Secret accessToken, String offerId) throws Exception {
    Reply reply = call(accessToken, "POST", "/api/organizations/offers/" + offerId + "/accept");
    assertEquals(200, reply.status(), reply::toString);
    return reply.map();
  }

  String acceptStatus(Secret accessToken, String offerId) throws Exception {
    return string(accept(accessToken, offerId).get("status"));
  }

  void seat(Secret managerToken, String organizationId, Person invitee, String role)
      throws Exception {
    Reply offered = invite(managerToken, organizationId, invitee.email(), role);
    assertEquals(201, offered.status(), offered::toString);
    assertEquals("accepted", acceptStatus(invitee.token(), offeredMembership(offered)));
  }

  Reply membersOf(Secret accessToken, String organizationId) throws Exception {
    return call(accessToken, "GET", "/api/organizations/" + organizationId + "/members");
  }

  List<Map<String, @Nullable Object>> memberRows(Secret accessToken, String organizationId)
      throws Exception {
    Reply reply = membersOf(accessToken, organizationId);
    assertEquals(200, reply.status(), reply::toString);
    return maps(reply.get("data"));
  }

  List<String> invitationIdsOf(Secret accessToken, String organizationId) throws Exception {
    Reply listed =
        call(accessToken, "GET", "/api/organizations/" + organizationId + "/invitations");
    assertEquals(200, listed.status(), listed::toString);
    return ids(listed.get("data"));
  }

  Reply offers(Secret accessToken) throws Exception {
    Reply reply = call(accessToken, "GET", "/api/organizations/offers");
    assertEquals(200, reply.status(), reply::toString);
    return reply;
  }

  List<String> offerIdsOf(Secret accessToken) throws Exception {
    return sorted(ids(offers(accessToken).get("offers")));
  }

  // ---- the organization API's seats ----

  private @Nullable Seats seats;

  /** The people, organization and rival the organization API cases share. */
  static final class Seats {
    final Person owner;
    final Person admin;
    final Person member;
    final Person outsider;
    final Person rival;
    final Person rivalMember;
    final Organization organization;
    final Organization rivalOrganization;
    final String rivalInvitationId;

    Seats(TenantWorld world) throws Exception {
      owner = world.person();
      admin = world.person();
      member = world.person();
      outsider = world.person();
      rival = world.person();
      rivalMember = world.person();
      organization = world.createOrganization(owner.token());
      world.seat(owner.token(), organization.id(), admin, "admin");
      world.seat(owner.token(), organization.id(), member, "member");
      rivalOrganization = world.createOrganization(rival.token());
      world.seat(rival.token(), rivalOrganization.id(), rivalMember, "member");
      rivalInvitationId =
          offeredInvitation(
              world.invite(rival.token(), rivalOrganization.id(), newEmail(), "member"));
    }
  }

  Seats seats() throws Exception {
    Seats current = seats;
    if (current == null) {
      current = new Seats(this);
      seats = current;
    }
    return current;
  }

  // ---- machine clients ----

  Reply machineToken(TenantContractClient client, @Nullable String scope) throws Exception {
    Map<String, String> body = fields("grant_type", "client_credentials");
    Secret secret = client.secret();
    if (secret == null) {
      body.put("client_id", client.id());
    }
    if (scope != null) {
      body.put("scope", scope);
    }
    return post(tokenEndpoint, secret == null ? null : basic(client), body);
  }

  Secret issuedTo(TenantContractClient client, @Nullable String scope) throws Exception {
    Reply issued = machineToken(client, scope);
    assertEquals(200, issued.status(), issued::toString);
    return Secret.of(string(issued.get("access_token")));
  }

  TenantContractClient addConfidentialClient(List<TenantContractMachinePermission> permissions)
      throws Exception {
    TenantContractClient client =
        tenant.addMachineClient(
            new TenantContractMachineClientOptions(List.of(ORGANIZATIONS_READ), permissions, true));
    assertNotNull(client.secret(), "a confidential application is issued a secret");
    return client;
  }

  static final String DIRECT = "type=contract_document&id=direct";
  static final String RANKED = "type=contract_document&id=ranked";

  /** The applications the client-credentials cases share, and the ranked grants they list. */
  static final class Machines {
    final TenantContractClient reader;
    final TenantContractClient unassigned;
    final Secret readerToken;
    final String userinfoEndpoint;

    Machines(TenantWorld world) throws Exception {
      Reply configuration =
          world.send("GET", world.url("/.well-known/openid-configuration"), null, null, null);
      userinfoEndpoint = string(configuration.get("userinfo_endpoint"));
      reader =
          world.addConfidentialClient(
              List.of(TenantContractMachinePermission.RESOURCE_GRANTS_READ));
      unassigned = world.addConfidentialClient(List.of());
      readerToken = world.issuedTo(reader, ORGANIZATIONS_READ);
      List<List<Object>> ranked =
          List.of(
              List.of("contract:review", TenantContractSubjectType.USER, world.member),
              List.of("contract:share", TenantContractSubjectType.USER, world.outsider),
              List.of("contract:approve", TenantContractSubjectType.USER, world.leaver),
              List.of("contract:comment", TenantContractSubjectType.USER, world.solo),
              List.of("contract:audit", TenantContractSubjectType.ORGANIZATION, world.home));
      for (List<Object> grant : ranked) {
        world.tenant.grant(
            "contract_document",
            "ranked",
            (TenantContractSubjectType) grant.get(1),
            (String) grant.get(2),
            List.of((String) grant.get(0)));
      }
    }
  }

  private @Nullable Machines machines;

  Machines machines() throws Exception {
    Machines current = machines;
    if (current == null) {
      current = new Machines(this);
      machines = current;
    }
    return current;
  }

  Reply grantsOn(@Nullable Secret accessToken, String query) throws Exception {
    return call(accessToken, "GET", "/api/resource-grants?" + query);
  }

  // ---- member-roles ----

  /** Asserts the built-in tiers are listed, each with no id. */
  static void assertBuiltInTiersHaveNoId(Reply listed) {
    assertEquals(200, listed.status(), listed::toString);
    for (String slug : List.of("owner", "admin", "member")) {
      Map<String, @Nullable Object> tier = null;
      for (Map<String, @Nullable Object> entry : maps(listed.body())) {
        if (slug.equals(entry.get("slug"))) {
          tier = entry;
          break;
        }
      }
      assertNotNull(tier, "the built-in " + slug + " tier is listed");
      assertFalse(tier.containsKey("id"), "the built-in " + slug + " tier has an id");
    }
  }

  /** Four tenant-wide roles over a run's own permission keys. */
  static final class KeyedRoles {
    private final TenantWorld world;
    final String run = UUID.randomUUID().toString().substring(0, 8);
    final String projectsRead = "contract-projects-" + run + ":read";
    final String projectsWrite = "contract-projects-" + run + ":write";
    final String reportsEdit = "contract-reports-" + run + ":edit";
    final String archiveRead = "contract-archive-" + run + ":read";
    final String archiveWrite = "contract-archive-" + run + ":write";
    final String projectLead;
    final String reportEditor;
    final String portalOwner;
    final String archivist;

    KeyedRoles(TenantWorld world) throws Exception {
      this.world = world;
      world.seats();
      projectLead = world.tenant.addRole(List.of(projectsRead, projectsWrite));
      reportEditor = world.tenant.addRole(List.of(reportsEdit));
      portalOwner = world.tenant.addRole(List.of(projectsRead, reportsEdit));
      archivist = world.tenant.addRole(List.of(archiveRead, archiveWrite));
    }

    List<String> all() {
      return List.of(projectLead, reportEditor, portalOwner, archivist);
    }

    Reply memberRoles(String query, @Nullable Secret accessToken) throws Exception {
      Seats seats = world.seats();
      return world.call(
          accessToken == null ? seats.admin.token() : accessToken,
          "GET",
          "/api/organizations/" + seats.organization.id() + "/member-roles" + query);
    }

    /** This run's roles the list offers, sorted; checks the built-in tiers carry no id. */
    List<String> offered(String query) throws Exception {
      Reply reply = memberRoles(query, null);
      assertBuiltInTiersHaveNoId(reply);
      List<String> ours = all();
      List<String> offered = new ArrayList<>();
      for (Map<String, @Nullable Object> entry : maps(reply.body())) {
        if (entry.get("id") instanceof String id && ours.contains(id)) {
          offered.add(id);
        }
      }
      return sorted(offered);
    }
  }

  private @Nullable KeyedRoles keyedRoles;

  KeyedRoles keyedRoles() throws Exception {
    KeyedRoles current = keyedRoles;
    if (current == null) {
      current = new KeyedRoles(this);
      keyedRoles = current;
    }
    return current;
  }

  // ---- application roles ----

  static final String APP_PERMISSION = "contract:app";

  /** The application role a manager grants, as member-roles lists it. */
  record AppRole(String id, String slug, String name) {}

  private @Nullable AppRole appRole;

  AppRole appRole() throws Exception {
    AppRole current = appRole;
    if (current == null) {
      Seats seats = seats();
      String roleId = tenant.addRole(List.of(APP_PERMISSION));
      Reply listed =
          call(
              seats.admin.token(),
              "GET",
              "/api/organizations/" + seats.organization.id() + "/member-roles");
      assertEquals(200, listed.status(), listed::toString);
      Map<String, @Nullable Object> found = null;
      for (Map<String, @Nullable Object> entry : maps(listed.body())) {
        if (roleId.equals(entry.get("id"))) {
          found = entry;
        }
      }
      assertNotNull(found, "member-roles does not list the role by its id");
      current = new AppRole(roleId, string(found.get("slug")), string(found.get("name")));
      appRole = current;
    }
    return current;
  }

  String rolesPath(String userId, String organizationId) {
    return "/api/organizations/" + organizationId + "/members/" + userId + "/roles";
  }

  /** A new person seated as a member of the shared organization. */
  Person seated() throws Exception {
    Seats seats = seats();
    Person person = person();
    seat(seats.owner.token(), seats.organization.id(), person, "member");
    return person;
  }

  Reply grantRole(Secret managerToken, String userId) throws Exception {
    return grantRole(managerToken, userId, appRole().id(), seats().organization.id());
  }

  Reply grantRole(Secret managerToken, String userId, String roleId, String organizationId)
      throws Exception {
    return call(managerToken, "POST", rolesPath(userId, organizationId), Map.of("roleId", roleId));
  }

  List<Map<String, @Nullable Object>> heldBy(String userId) throws Exception {
    Seats seats = seats();
    return heldBy(userId, seats.admin.token(), seats.organization.id());
  }

  List<Map<String, @Nullable Object>> heldBy(
      String userId, Secret managerToken, String organizationId) throws Exception {
    Reply reply = call(managerToken, "GET", rolesPath(userId, organizationId));
    assertEquals(200, reply.status(), reply::toString);
    return maps(reply.body());
  }

  /** Whether {@code /api/check} answers the application permission, in an organization or not. */
  boolean holds(Secret accessToken, @Nullable String organizationId) throws Exception {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("permissions", List.of(APP_PERMISSION));
    if (organizationId != null) {
      body.put("resource", Map.of("type", "organization", "id", organizationId));
    }
    Reply reply = ask(accessToken, "/api/check", body);
    assertEquals(200, reply.status(), reply::toString);
    return Boolean.TRUE.equals(asMap(reply.get("results")).get(APP_PERMISSION));
  }

  // ---- the account API ----

  List<Map<String, @Nullable Object>> sessionsOf(Secret accessToken) throws Exception {
    Reply reply = call(accessToken, "GET", "/api/account/sessions");
    assertEquals(200, reply.status(), reply::toString);
    return maps(reply.get("sessions"));
  }

  static List<String> currentOf(List<Map<String, @Nullable Object>> sessions) {
    List<String> current = new ArrayList<>();
    for (Map<String, @Nullable Object> session : sessions) {
      if (Boolean.TRUE.equals(session.get("current"))) {
        current.add(string(session.get("id")));
      }
    }
    return current;
  }

  static List<@Nullable Object> currentFlags(List<Map<String, @Nullable Object>> sessions) {
    List<@Nullable Object> flags = new ArrayList<>();
    for (Map<String, @Nullable Object> session : sessions) {
      flags.add(session.get("current"));
    }
    return flags;
  }

  Map<String, @Nullable Object> linkedOf(Secret accessToken) throws Exception {
    Reply reply = call(accessToken, "GET", "/api/account/linked-accounts");
    assertEquals(200, reply.status(), reply::toString);
    return reply.map();
  }

  // ---- values ----

  static String basic(TenantContractClient client) {
    Secret secret = Objects.requireNonNull(client.secret(), "a confidential client's secret");
    String pair =
        URLEncoder.encode(client.id(), StandardCharsets.UTF_8)
            + ":"
            + URLEncoder.encode(secret.expose(), StandardCharsets.UTF_8);
    return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
  }

  static String form(Map<String, String> fields) {
    List<String> pairs = new ArrayList<>();
    fields.forEach((name, value) ->
        pairs.add(
            URLEncoder.encode(name, StandardCharsets.UTF_8)
                + "="
                + URLEncoder.encode(value, StandardCharsets.UTF_8)));
    return String.join("&", pairs);
  }

  static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  static Map<String, String> fields(String... namesAndValues) {
    Map<String, String> map = new LinkedHashMap<>();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      map.put(namesAndValues[i], namesAndValues[i + 1]);
    }
    return map;
  }

  /** A JSON object of names and values, in order. */
  static Map<String, @Nullable Object> object(@Nullable Object... namesAndValues) {
    Map<String, @Nullable Object> map = new LinkedHashMap<>();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      map.put(string(namesAndValues[i]), namesAndValues[i + 1]);
    }
    return map;
  }

  @SuppressWarnings("unchecked")
  static Map<String, @Nullable Object> asMap(@Nullable Object value) {
    assertTrue(value instanceof Map<?, ?>, () -> "expected a JSON object, got " + value);
    return (Map<String, @Nullable Object>) Objects.requireNonNull(value);
  }

  @SuppressWarnings("unchecked")
  static List<@Nullable Object> asList(@Nullable Object value) {
    assertTrue(value instanceof List<?>, () -> "expected a JSON array, got " + value);
    return (List<@Nullable Object>) Objects.requireNonNull(value);
  }

  static List<Map<String, @Nullable Object>> maps(@Nullable Object value) {
    List<Map<String, @Nullable Object>> rows = new ArrayList<>();
    for (Object row : asList(value)) {
      rows.add(asMap(row));
    }
    return rows;
  }

  static List<String> ids(@Nullable Object value) {
    List<String> ids = new ArrayList<>();
    for (Map<String, @Nullable Object> row : maps(value)) {
      ids.add(string(row.get("id")));
    }
    return ids;
  }

  static String string(@Nullable Object value) {
    assertTrue(value instanceof String, () -> "expected a string, got " + value);
    return (String) Objects.requireNonNull(value);
  }

  /** A permissions claim as a sorted list, empty when absent. */
  static List<String> sortedStrings(@Nullable Object value) {
    if (value == null) {
      return List.of();
    }
    List<String> values = new ArrayList<>();
    for (Object entry : asList(value)) {
      values.add(string(entry));
    }
    return sorted(values);
  }

  static List<String> sorted(List<String> values) {
    List<String> copy = new ArrayList<>(values);
    copy.sort(null);
    return copy;
  }

  static List<String> sorted(String... values) {
    return sorted(List.of(values));
  }

  /** Whether a claim is absent, as a falsy value in JSON is. */
  static boolean falsy(@Nullable Object value) {
    return value == null
        || Boolean.FALSE.equals(value)
        || "".equals(value)
        || (value instanceof Number n && n.doubleValue() == 0);
  }
}
