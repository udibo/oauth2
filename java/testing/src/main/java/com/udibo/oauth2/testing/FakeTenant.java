package com.udibo.oauth2.testing;

import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GenerateTokenRequest;
import com.udibo.oauth2.GrantSettings;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Grants;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.JwtTokenGenerator;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenRequest;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.ReturnTo;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Collator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * A stand-in for a Udibo Identity tenant, for testing an app that signs in against one without
 * running the identity service. It answers the tenant's protocol surface (discovery, authorize,
 * token, revocation, introspection, UserInfo, JWKS), the caller's own {@code GET /api/memberships},
 * the two authorization questions {@code POST /api/check} and {@code POST /api/check/batch}, the
 * organization API under {@code /api/organizations}, and the account API under {@code
 * /api/account}, with the same shapes and refusals a real tenant uses. To the app itself it answers
 * the {@code client_credentials} grant, for a client registered with it, and {@code GET
 * /api/resource-grants} under that machine token, which lists who holds a grant on one resource
 * once the client holds {@code resource_grants.read}.
 *
 * <p>Nothing here is interactive: {@link #signInAs} decides who the next authorization request
 * authenticates, and there is no consent step. Serve {@link #handle} on the origin passed as the
 * issuer, or hand {@link #transport()} to the client under test.
 *
 * <pre>{@code
 * FakeTenant tenant = FakeTenant.builder("https://tenant.test").build();
 * tenant.addUser(FakeTenantUser.builder("user-1", "ada").build());
 * tenant.signInAs("user-1");
 * }</pre>
 *
 * <p>The port of TypeScript's {@code createFakeTenant}. Requests are answered one at a time, so a
 * test may call it from several threads.
 */
public final class FakeTenant {
  private static final String AUTHORIZATION_PATH = "/api/oauth2/authorize";
  private static final String TOKEN_PATH = "/api/oauth2/token";
  private static final String REVOCATION_PATH = "/api/oauth2/revoke";
  private static final String INTROSPECTION_PATH = "/api/oauth2/introspect";
  private static final String USERINFO_PATH = "/api/oauth2/userinfo";
  private static final String JWKS_PATH = "/api/oauth2/jwks";

  private static final int MAX_PERMISSIONS = 50;
  private static final int MAX_REGISTERED_PERMISSIONS = 500;
  private static final int MAX_BATCH_IDS = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int METADATA_MAX_BYTES = 16 * 1024;
  private static final int METADATA_MAX_DEPTH = 8;
  private static final Duration INVITATION_LIFETIME = Duration.ofDays(7);
  private static final int RETURN_TO_MAX_LENGTH = 2048;
  private static final Pattern SLUG = Pattern.compile("^[a-z0-9]+(?:-[a-z0-9]+)*$");
  private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
  private static final Pattern CONTROL_CHARACTERS = Pattern.compile("\\p{Cc}");
  private static final Pattern ASCII_CONTROL_CHARACTERS = Pattern.compile("[\\x00-\\x1f\\x7f]");
  private static final int RESOURCE_TYPE_MAX_LENGTH = 64;
  private static final int RESOURCE_ID_MAX_LENGTH = 255;

  private static final List<String> BUILT_IN_ROLE_SLUGS = List.of("owner", "admin", "member");
  private static final List<String> BUILT_IN_ROLE_NAMES = List.of("Owner", "Admin", "Member");
  private static final String ORGANIZATIONS_READ = "identity:organizations:read";
  private static final List<String> MACHINE_SCOPES =
      List.of(ORGANIZATIONS_READ, "identity:organizations:write");
  private static final List<String> OIDC_SCOPES = List.of("openid", "profile", "email");
  private static final String UNSTATED_ALLOWLIST =
      "A client_credentials application has to state the scopes its tokens may be granted: pass"
          + " `scopes`, an empty list to deny every scope.";
  private static final String ORGANIZATION_ID_REFUSAL =
      "organization_id is only accepted on the refresh_token grant";
  private static final String USER_TOKEN_REFUSAL =
      "Resource grants are placed and read by your application, not by the person using it. Call"
          + " this with your application's own client credentials after deciding, in your own"
          + " logic, that the share is allowed.";
  private static final String MACHINE_TOKEN_REFUSAL =
      "A machine credential has no self to answer for.";
  private static final String OWNER = "owner";
  private static final List<String> MANAGER_ROLES = List.of("owner", "admin");
  private static final List<String> DEFAULT_ROLES = List.of("member");
  private static final List<String> BUILT_IN_APP_ROLES =
      List.of("owner", "admin", "support", "member");
  private static final String LOGIN_SESSION_COOKIE = "fake_tenant_session";
  private static final String ORGANIZATION_NOT_FOUND = "Organization not found";
  private static final String MEMBER_NOT_FOUND = "organization member not found";
  private static final Map<String, @Nullable Object> PERSON_ONLY =
      Map.of("reason", "machine_token");
  private static final DateTimeFormatter ISO =
      DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
  private static final Pattern SEGMENT = Pattern.compile("([^/]+)");

  /** What the next credential minted for a person carries. */
  private record Issuance(@Nullable String organizationId, @Nullable String sessionId) {
    static final Issuance NONE = new Issuance(null, null);
  }

  /** One sign-in; compared by identity, as each is its own event. */
  private static final class SignIn {
    final String userId;
    final @Nullable String organizationId;
    final @Nullable String sessionId;

    SignIn(String userId, @Nullable String organizationId, @Nullable String sessionId) {
      this.userId = userId;
      this.organizationId = organizationId;
      this.sessionId = sessionId;
    }
  }

  private static final class Credential {
    final @Nullable String organizationId;
    final @Nullable String sessionId;
    final @Nullable String boundSessionId;
    @Nullable String refreshToken;
    @Nullable SignIn signIn;

    Credential(Issuance issuance, @Nullable String boundSessionId) {
      this.organizationId = issuance.organizationId();
      this.sessionId = issuance.sessionId();
      this.boundSessionId = boundSessionId;
    }
  }

  private record ChosenSignIn(String userId, FakeTenantSignIn signIn) {}

  private static final class DefinedRole {
    final String id;
    final String slug;
    final String name;
    final List<String> permissions;

    DefinedRole(String id, String slug, String name, List<String> permissions) {
      this.id = id;
      this.slug = slug;
      this.name = name;
      this.permissions = permissions;
    }
  }

  private record AppRoleAssignment(
      String id, String organizationId, String userId, String roleId) {}

  private static final class MembershipGrant {
    final String id;
    final String organizationId;
    final String userId;
    final String role;
    final @Nullable String invitedByUserId;
    @Nullable Instant acceptedAt;
    @Nullable String returnTo;
    final Instant createdAt;
    Instant updatedAt;

    MembershipGrant(
        String organizationId,
        String userId,
        String role,
        @Nullable String invitedByUserId,
        @Nullable Instant acceptedAt,
        @Nullable String returnTo,
        Instant now) {
      this.id = UUID.randomUUID().toString();
      this.organizationId = organizationId;
      this.userId = userId;
      this.role = role;
      this.invitedByUserId = invitedByUserId;
      this.acceptedAt = acceptedAt;
      this.returnTo = returnTo;
      this.createdAt = now;
      this.updatedAt = now;
    }
  }

  private static final class Organization {
    final String id;
    String slug;
    String name;
    Map<String, @Nullable Object> metadata = Map.of();
    final Instant createdAt;
    Instant updatedAt;
    List<MembershipGrant> grants = new ArrayList<>();
    final Map<String, List<String>> permissions = new HashMap<>();

    Organization(String id, String slug, String name, Instant now) {
      this.id = id;
      this.slug = slug;
      this.name = name;
      this.createdAt = now;
      this.updatedAt = now;
    }
  }

  private static final class Invitation {
    final String id = UUID.randomUUID().toString();
    final String organizationId;
    final String email;
    final String role;
    final @Nullable String invitedByUserId;
    final Instant expiresAt;
    @Nullable Instant acceptedAt;
    @Nullable String acceptedByUserId;
    final @Nullable String returnTo;
    final Instant createdAt;
    Instant updatedAt;
    @Nullable Instant deletedAt;

    Invitation(
        String organizationId,
        String email,
        String role,
        @Nullable String invitedByUserId,
        @Nullable String returnTo,
        Instant now) {
      this.organizationId = organizationId;
      this.email = email;
      this.role = role;
      this.invitedByUserId = invitedByUserId;
      this.expiresAt = now.plus(INVITATION_LIFETIME);
      this.returnTo = returnTo;
      this.createdAt = now;
      this.updatedAt = now;
    }
  }

  private static final class LoginSession {
    final String id = UUID.randomUUID().toString();
    final Secret secret = Secret.of(UUID.randomUUID().toString());
    final String userId;
    final Instant createdAt;
    Instant lastActiveAt;
    final @Nullable String ipAddress;
    final @Nullable String userAgent;

    LoginSession(
        String userId, Instant now, @Nullable String ipAddress, @Nullable String userAgent) {
      this.userId = userId;
      this.createdAt = now;
      this.lastActiveAt = now;
      this.ipAddress = ipAddress;
      this.userAgent = userAgent;
    }
  }

  private record LinkedAccount(
      String id,
      String userId,
      String provider,
      String displayName,
      @Nullable String email,
      Instant createdAt) {}

  private static final class Caller {
    final FakeTenantUser user;
    final @Nullable String organizationId;
    final Secret accessToken;

    Caller(FakeTenantUser user, @Nullable String organizationId, Secret accessToken) {
      this.user = user;
      this.organizationId = organizationId;
      this.accessToken = accessToken;
    }
  }

  private record MachineCaller(FakeTenantClient client, List<String> scopes) {}

  private record ResourceGrant(
      FakeTenantGrant grant, String id, String role, @Nullable String roleId) {}

  @FunctionalInterface
  private interface Route {
    HttpResponse answer(HttpRequest request, List<String> params) throws Exception;
  }

  @FunctionalInterface
  private interface CallerRoute {
    HttpResponse answer(Caller caller, HttpRequest request, List<String> params) throws Exception;
  }

  private record Pattern3(String method, Pattern pattern, Route route) {}

  /** Builds a {@link FakeTenant}. */
  public static final class Builder {
    private final String issuer;
    private Clock clock = Clock.systemUTC();

    private Builder(String issuer) {
      this.issuer = Objects.requireNonNull(issuer, "issuer");
    }

    /**
     * The time source for the tenant's tokens, sessions and invitations, so a test can cross
     * expiries with a {@link ManualClock}. Defaults to the system clock.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder clock(Clock value) {
      clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Builds the tenant.
     *
     * @return the tenant
     */
    public FakeTenant build() {
      return new FakeTenant(this);
    }
  }

  /**
   * Starts building a tenant.
   *
   * @param issuer the origin the tenant is served on, exactly as the app under test configures its
   *     issuer; every advertised endpoint and every JWT {@code iss} is built from it
   * @return a builder
   */
  public static Builder builder(String issuer) {
    return new Builder(issuer);
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final String issuer;
  private final Clock clock;
  private final StaticSigningKeyProvider signingKeys;
  private final Map<String, FakeTenantUser> users = new LinkedHashMap<>();
  private final Map<String, Map<String, @Nullable Object>> userMetadata = new HashMap<>();
  private final Map<String, Organization> organizations = new LinkedHashMap<>();
  private final Map<String, DefinedRole> definedRoles = new LinkedHashMap<>();
  private final Set<String> deregisteredPermissions = new HashSet<>();
  private final List<AppRoleAssignment> appRoles = new ArrayList<>();
  private final Map<String, Invitation> invitations = new LinkedHashMap<>();
  private final Set<String> resourceTypes = new HashSet<>();
  private final List<ResourceGrant> grants = new ArrayList<>();
  private final Map<String, String> resourceRoleIds = new HashMap<>();
  private final Map<String, LoginSession> loginSessions = new LinkedHashMap<>();
  private final Map<String, LinkedAccount> linkedAccounts = new LinkedHashMap<>();
  private final Map<String, Credential> credentials = new LinkedHashMap<>();
  private final Set<String> redirectOrigins = new HashSet<>();
  private final Set<String> confidentialClients = new HashSet<>();
  private final Map<String, Issuance> pendingIssuance = new HashMap<>();
  private final Map<String, SignIn> signInOfCode = new HashMap<>();
  private final Map<String, SignIn> signInOfRefreshToken = new HashMap<>();
  private @Nullable ChosenSignIn signedIn;

  private final MemoryAuthorizationServer.Services<FakeTenantClient, FakeTenantUser> services;
  private final AuthorizationServer<
          FakeTenantClient,
          FakeTenantUser,
          MemoryAuthorizationServer.Services<FakeTenantClient, FakeTenantUser>>
      server;
  private final ResourceServer<FakeTenantClient, FakeTenantUser> resourceServer;
  private final Map<String, Route> routes = new HashMap<>();
  private final List<Pattern3> patterns = new ArrayList<>();

  private FakeTenant(Builder b) {
    issuer = origin(URI.create(b.issuer));
    clock = b.clock;
    signingKeys =
        new StaticSigningKeyProvider(List.of(SigningKey.generate(SigningAlgorithm.ES256)));
    MemoryUserService<FakeTenantUser> userService = MemoryUserService.create();
    MemoryClientService<FakeTenantClient, FakeTenantUser> clientService =
        MemoryClientService.create(userService);
    MemoryAuthorizationCodeService<FakeTenantClient, FakeTenantUser> codes =
        MemoryAuthorizationCodeService.create(clock, AuthorizationCodeService.DEFAULT_LIFETIME);
    MemoryDeviceAuthorizationService<FakeTenantClient, FakeTenantUser> devices =
        MemoryDeviceAuthorizationService.create(
            clock,
            DeviceAuthorizationService.DEFAULT_LIFETIME,
            DeviceAuthorizationService.DEFAULT_INTERVAL);
    MemoryTokenStore<FakeTenantClient, FakeTenantUser> tokens =
        MemoryTokenStore.create(codes, devices, clock);
    services =
        new MemoryAuthorizationServer.Services<>(
            clientService,
            tokens,
            new TenantTokenPolicy(clock),
            new TenantTokenGenerator(),
            codes,
            devices,
            userService);
    AuthorizationServerContext<MemoryAuthorizationServer.Services<FakeTenantClient, FakeTenantUser>>
        context =
            AuthorizationServerContext.builder(services)
                .issuer(issuer)
                .endpoint(AuthorizationServerEndpoint.AUTHORIZATION, issuer + AUTHORIZATION_PATH)
                .endpoint(AuthorizationServerEndpoint.TOKEN, issuer + TOKEN_PATH)
                .endpoint(AuthorizationServerEndpoint.REVOCATION, issuer + REVOCATION_PATH)
                .endpoint(AuthorizationServerEndpoint.INTROSPECTION, issuer + INTROSPECTION_PATH)
                .endpoint(AuthorizationServerEndpoint.USERINFO, issuer + USERINFO_PATH)
                .endpoint(AuthorizationServerEndpoint.JWKS, issuer + JWKS_PATH)
                .build();
    List<String> scopesSupported = new ArrayList<>(List.of("openid", "profile", "email"));
    scopesSupported.add("offline_access");
    scopesSupported.addAll(MACHINE_SCOPES);
    server =
        AuthorizationServer
            .<FakeTenantClient, FakeTenantUser,
                MemoryAuthorizationServer.Services<FakeTenantClient, FakeTenantUser>>
                builder(context)
            .clock(clock)
            .grant(
                AuthorizationCodeGrant.<FakeTenantClient, FakeTenantUser>builder()
                    .clock(clock)
                    .allowRefreshToken(true)
                    .build())
            .grant(
                RefreshTokenGrant.<FakeTenantClient, FakeTenantUser>builder().clock(clock).build())
            .grant(
                ClientCredentialsGrant.<FakeTenantClient, FakeTenantUser>builder()
                    .clock(clock)
                    .build())
            .signingKeys(signingKeys)
            .scopesSupported(scopesSupported)
            .userClaims((user, scope, client, authenticationContext) -> userInfoClaims(user))
            .canIntrospectToken((client, token, tokenType) ->
                confidentialClients.contains(client.id())
                    && client.id().equals(token.client().id()))
            .introspectionClaims(this::introspectionClaims)
            .build();
    resourceServer =
        ResourceServer.<FakeTenantClient, FakeTenantUser>builder(
                token -> services.tokenService().getToken(token))
            .clock(clock)
            .build();
    registerRoutes();
  }

  // ---------------------------------------------------------------- token policy and generator

  private static List<String> machineScopeCeiling(FakeTenantClient client) {
    List<String> scopes = client.scopes();
    return scopes == null ? List.of() : scopes.stream().filter(MACHINE_SCOPES::contains).toList();
  }

  private static final class TenantTokenPolicy
      implements TokenPolicy<FakeTenantClient, FakeTenantUser> {
    private final DefaultTokenPolicy<FakeTenantClient, FakeTenantUser> defaults;

    TenantTokenPolicy(Clock clock) {
      defaults =
          DefaultTokenPolicy.<FakeTenantClient, FakeTenantUser>builder().clock(clock).build();
    }

    @Override
    public ScopeDecision acceptedScope(
        FakeTenantClient client, @Nullable FakeTenantUser user, @Nullable Scope scope) {
      if (scope == null || user != null) {
        return ScopeDecision.accept();
      }
      List<String> ceiling = machineScopeCeiling(client);
      boolean allowed = true;
      for (String name : scope) {
        if (OIDC_SCOPES.contains(name) || !ceiling.contains(name)) {
          allowed = false;
        }
      }
      return allowed ? ScopeDecision.accept() : ScopeDecision.reject();
    }

    @Override
    public Instant accessTokenExpiresAt(
        FakeTenantClient client, @Nullable FakeTenantUser user, @Nullable Scope scope) {
      return defaults.accessTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenExpiresAt(
        FakeTenantClient client, FakeTenantUser user, @Nullable Scope scope) {
      return defaults.refreshTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenFamilyExpiresAt(
        FakeTenantClient client,
        @Nullable FakeTenantUser user,
        Instant familyCreatedAt,
        @Nullable Scope scope) {
      return defaults.refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope);
    }
  }

  private final class TenantTokenGenerator
      implements TokenGenerator<FakeTenantClient, FakeTenantUser> {
    @Override
    public Secret generateAccessToken(AccessTokenRequest<FakeTenantClient, FakeTenantUser> request)
        throws Exception {
      FakeTenantClient client = request.client();
      FakeTenantUser user = request.user();
      Issuance pending = user == null ? null : pendingIssuance.get(user.id());
      Issuance issuance = pending == null ? Issuance.NONE : pending;
      Secret accessToken =
          client.accessTokenFormat() == AccessTokenFormat.JWT
              ? jwtGenerator(client, user, issuance.organizationId()).generateAccessToken(request)
              : Secret.of(UUID.randomUUID().toString());
      credentials.put(
          accessToken.expose(),
          new Credential(
              issuance,
              client.type() == FakeTenantClient.Type.THIRD_PARTY ? null : issuance.sessionId()));
      return accessToken;
    }

    @Override
    public Secret generateRefreshToken(
        RefreshTokenRequest<FakeTenantClient, FakeTenantUser> request) {
      return Secret.of(UUID.randomUUID().toString());
    }
  }

  private JwtTokenGenerator<FakeTenantClient, FakeTenantUser> jwtGenerator(
      FakeTenantClient client, @Nullable FakeTenantUser user, @Nullable String organizationId) {
    String audience = client.audience();
    JwtTokenGenerator.Builder<FakeTenantClient, FakeTenantUser> builder =
        JwtTokenGenerator.<FakeTenantClient, FakeTenantUser>builder(signingKeys, issuer)
            .audience(audience != null ? audience : client.id())
            .clock(clock);
    if (user != null) {
      builder.userClaims((u, scope, c, authenticationContext) -> {
        Map<String, @Nullable Object> claims = new LinkedHashMap<>();
        claims.put("username", user.username().orElse(null));
        claims.putAll(authorizationClaims(user.id(), organizationId));
        return claims;
      });
    }
    return builder.build();
  }

  // ---------------------------------------------------------------- membership and permissions

  private List<String> acceptedRoles(@Nullable String organizationId, String userId) {
    if (organizationId == null) {
      return List.of();
    }
    Organization organization = organizations.get(organizationId);
    if (organization == null) {
      return List.of();
    }
    List<String> roles = new ArrayList<>();
    for (MembershipGrant grant : organization.grants) {
      if (grant.userId.equals(userId) && grant.acceptedAt != null) {
        roles.add(grant.role);
      }
    }
    return roles;
  }

  private boolean isMember(@Nullable String organizationId, String userId) {
    return !acceptedRoles(organizationId, userId).isEmpty();
  }

  private boolean holdsAny(String organizationId, String userId, List<String> roles) {
    return acceptedRoles(organizationId, userId).stream().anyMatch(roles::contains);
  }

  private @Nullable DefinedRole definedRoleById(String roleId) {
    for (DefinedRole role : definedRoles.values()) {
      if (role.id.equals(roleId)) {
        return role;
      }
    }
    return null;
  }

  private List<AppRoleAssignment> appRolesHeld(String organizationId, String userId) {
    return appRoles.stream()
        .filter(a -> a.organizationId().equals(organizationId) && a.userId().equals(userId))
        .toList();
  }

  private boolean registered(String key) {
    return !deregisteredPermissions.contains(key);
  }

  private Set<String> permissionsIn(String userId, @Nullable String organizationId) {
    List<String> all = new ArrayList<>();
    FakeTenantUser user = users.get(userId);
    if (user != null) {
      all.addAll(user.permissions());
    }
    if (organizationId != null && isMember(organizationId, userId)) {
      Organization organization = Objects.requireNonNull(organizations.get(organizationId));
      all.addAll(organization.permissions.getOrDefault(userId, List.of()));
      for (AppRoleAssignment assignment : appRolesHeld(organizationId, userId)) {
        DefinedRole role = definedRoleById(assignment.roleId());
        if (role != null) {
          all.addAll(role.permissions);
        }
      }
    }
    Set<String> held = new LinkedHashSet<>();
    for (String key : all) {
      if (registered(key)) {
        held.add(key);
      }
    }
    return held;
  }

  private Map<String, @Nullable Object> organizationClaims(
      String userId, @Nullable String organizationId) {
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    if (organizationId == null || !isMember(organizationId, userId)) {
      return claims;
    }
    claims.put("org_id", organizationId);
    claims.put("org_slug", Objects.requireNonNull(organizations.get(organizationId)).slug);
    claims.put("org_roles", acceptedRoles(organizationId, userId));
    return claims;
  }

  private Map<String, @Nullable Object> authorizationClaims(
      String userId, @Nullable String organizationId) {
    Map<String, @Nullable Object> organization = organizationClaims(userId, organizationId);
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    claims.put(
        "permissions", List.copyOf(permissionsIn(userId, (String) organization.get("org_id"))));
    claims.putAll(organization);
    return claims;
  }

  private Map<String, @Nullable Object> userInfoClaims(FakeTenantUser user) {
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    claims.put("preferred_username", user.username().orElse(null));
    claims.put("name", user.name());
    claims.put("email", user.email());
    claims.put("email_verified", user.email() != null ? user.emailVerified() : null);
    ChosenSignIn chosen = signedIn;
    claims.putAll(
        organizationClaims(
            user.id(),
            chosen != null && chosen.userId().equals(user.id())
                ? chosen.signIn().organizationId()
                : null));
    return claims;
  }

  private Map<String, @Nullable Object> introspectionClaims(
      Token<FakeTenantClient, FakeTenantUser> token) {
    FakeTenantUser user = token.user();
    if (user == null) {
      return Map.of();
    }
    Credential credential = credentials.get(token.accessToken().expose());
    return authorizationClaims(user.id(), credential == null ? null : credential.organizationId);
  }

  // ---------------------------------------------------------------- responses

  private static HttpResponse json(int status, @Nullable Object body) {
    return HttpResponse.of(
        status, HttpHeaders.of("Content-Type", "application/json"), Json.write(body));
  }

  private static HttpResponse json(@Nullable Object body) {
    return json(200, body);
  }

  private static HttpResponse problem(
      int status, String detail, Map<String, ? extends @Nullable Object> extensions) {
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("status", status);
    body.put("detail", detail);
    body.putAll(extensions);
    return HttpResponse.of(
        status, HttpHeaders.of("Content-Type", "application/problem+json"), Json.write(body));
  }

  private static HttpResponse problem(int status, String detail) {
    return problem(status, detail, Map.of());
  }

  private static HttpResponse invalid(String field, String message) {
    return problem(400, message, Map.of("fieldErrors", Map.of(field, message)));
  }

  private static HttpResponse noContent() {
    return HttpResponse.of(204, HttpHeaders.EMPTY, new byte[0]);
  }

  private static HttpResponse noStore(HttpResponse response) {
    return HttpResponse.of(
        response.status(),
        response.headers().toBuilder().set("Cache-Control", "no-store").build(),
        response.body());
  }

  private static HttpResponse authError(Exception error) {
    OAuth2Exception e = OAuth2Exception.from(error);
    HttpHeaders.Builder headers = HttpHeaders.builder();
    for (Map.Entry<String, List<String>> field : e.headers().map().entrySet()) {
      if (field.getKey().equalsIgnoreCase("content-type")) {
        continue;
      }
      for (String value : field.getValue()) {
        headers.add(field.getKey(), value);
      }
    }
    headers.set("Content-Type", "application/json");
    return HttpResponse.of(e.status(), headers.build(), e.toOAuth2JsonBytes());
  }

  private static @Nullable String iso(@Nullable Instant instant) {
    return instant == null ? null : ISO.format(instant);
  }

  // ---------------------------------------------------------------- request parsing

  private static boolean isRecord(@Nullable Object value) {
    return value instanceof Map<?, ?>;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, @Nullable Object> record(@Nullable Object value) {
    return (Map<String, @Nullable Object>) Objects.requireNonNull(value);
  }

  /** The request's JSON body, or {@code null} when it is empty or not JSON. */
  private static @Nullable Object jsonBody(HttpRequest request) {
    String text = new String(request.body(), StandardCharsets.UTF_8);
    if (text.isEmpty()) {
      return null;
    }
    try {
      return Json.parse(text);
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static boolean isEmptyBody(HttpRequest request) {
    String text = new String(request.body(), StandardCharsets.UTF_8);
    if (text.isBlank()) {
      return true;
    }
    try {
      return Json.parse(text) instanceof Map<?, ?> map && map.isEmpty();
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  private static @Nullable List<String> asPermissions(@Nullable Object value) {
    List<?> list = value instanceof String s ? List.of(s) : value instanceof List<?> l ? l : null;
    if (list == null || list.isEmpty() || list.size() > MAX_PERMISSIONS) {
      return null;
    }
    List<String> out = new ArrayList<>();
    for (Object entry : list) {
      if (!(entry instanceof String s) || s.isEmpty()) {
        return null;
      }
      out.add(s);
    }
    return out;
  }

  private static int depthOf(@Nullable Object value) {
    Collection<?> children;
    if (value instanceof Map<?, ?> map) {
      children = map.values();
    } else if (value instanceof List<?> list) {
      children = list;
    } else {
      return 0;
    }
    int deepest = 0;
    for (Object child : children) {
      deepest = Math.max(deepest, depthOf(child));
    }
    return 1 + deepest;
  }

  private static @Nullable String metadataProblem(@Nullable Object value) {
    if (!isRecord(value)) {
      return "Metadata must be a JSON object";
    }
    if (depthOf(value) > METADATA_MAX_DEPTH) {
      return "Metadata must not nest deeper than " + METADATA_MAX_DEPTH + " levels";
    }
    String json = Json.write(value);
    if (json.getBytes(StandardCharsets.UTF_8).length > METADATA_MAX_BYTES) {
      return "Metadata must be at most " + METADATA_MAX_BYTES + " bytes";
    }
    if (json.contains("\\u0000")) {
      return "Metadata must not contain NUL characters";
    }
    return null;
  }

  private static @Nullable String nameProblem(@Nullable Object value) {
    if (!(value instanceof String s)
        || s.isEmpty()
        || s.length() > 100
        || CONTROL_CHARACTERS.matcher(s).find()) {
      return "name must be 1 to 100 characters with no control characters";
    }
    return null;
  }

  private static @Nullable String slugProblem(@Nullable Object value) {
    if (!(value instanceof String s) || s.length() > 100 || !SLUG.matcher(s).matches()) {
      return "Must be lowercase letters, numbers and single hyphens";
    }
    return null;
  }

  private static String encodeCursor(String id, String direction) {
    Map<String, @Nullable Object> cursor = new LinkedHashMap<>();
    cursor.put("id", id);
    cursor.put("direction", direction);
    return Base64.getEncoder().encodeToString(Json.write(cursor).getBytes(StandardCharsets.UTF_8));
  }

  private record Cursor(String id, String direction) {}

  private static @Nullable Cursor decodeCursor(@Nullable String value) {
    if (value == null || value.isEmpty()) {
      return null;
    }
    try {
      Object cursor = Json.parse(Base64.getDecoder().decode(value));
      if (cursor instanceof Map<?, ?> map
          && map.get("id") instanceof String id
          && map.get("direction") instanceof String direction
          && (direction.equals("next") || direction.equals("prev"))) {
        return new Cursor(id, direction);
      }
      return null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static int pageLimit(@Nullable String text) {
    if (text == null) {
      return DEFAULT_PAGE_SIZE;
    }
    String trimmed = text.strip();
    double requested;
    if (trimmed.isEmpty()) {
      requested = 0;
    } else {
      try {
        requested = Double.parseDouble(trimmed);
      } catch (NumberFormatException e) {
        return DEFAULT_PAGE_SIZE;
      }
    }
    if (Double.isNaN(requested) || Double.isInfinite(requested)) {
      return DEFAULT_PAGE_SIZE;
    }
    return (int) Math.min(Math.max(Math.floor(requested), 1), MAX_PAGE_SIZE);
  }

  private static Map<String, @Nullable Object> page(
      List<Map<String, @Nullable Object>> rows, HttpRequest request) {
    Form params = query(request);
    int limit = pageLimit(params.first("limit"));
    List<Map<String, @Nullable Object>> sorted = new ArrayList<>(rows);
    sorted.sort(Comparator.comparing(row -> (String) Objects.requireNonNull(row.get("id"))));
    Cursor cursor = decodeCursor(params.first("cursor"));
    List<Map<String, @Nullable Object>> data;
    boolean hasMore;
    if (cursor != null && cursor.direction().equals("prev")) {
      List<Map<String, @Nullable Object>> before =
          sorted.stream()
              .filter((Map<String, @Nullable Object> row) -> idOf(row).compareTo(cursor.id()) < 0)
              .toList();
      data = before.subList(Math.max(0, before.size() - limit), before.size());
      hasMore = before.size() > limit;
    } else {
      List<Map<String, @Nullable Object>> after =
          cursor == null
              ? sorted
              : sorted.stream()
                  .filter(
                      (Map<String, @Nullable Object> row) -> idOf(row).compareTo(cursor.id()) > 0)
                  .toList();
      data = after.subList(0, Math.min(limit, after.size()));
      hasMore = after.size() > limit;
    }
    Map<String, @Nullable Object> cursors = new LinkedHashMap<>();
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("data", List.copyOf(data));
    out.put("cursors", cursors);
    if (data.isEmpty()) {
      cursors.put("next", null);
      cursors.put("prev", null);
      out.put("hasMore", false);
      return out;
    }
    String first = idOf(data.get(0));
    cursors.put("next", encodeCursor(idOf(data.get(data.size() - 1)), "next"));
    cursors.put(
        "prev",
        sorted.stream()
                .anyMatch((Map<String, @Nullable Object> row) -> idOf(row).compareTo(first) < 0)
            ? encodeCursor(first, "prev")
            : null);
    out.put("hasMore", hasMore);
    return out;
  }

  private static String idOf(Map<String, @Nullable Object> row) {
    return (String) Objects.requireNonNull(row.get("id"));
  }

  private static Form query(HttpRequest request) {
    String query = request.uri().getRawQuery();
    return query == null ? Form.EMPTY : Form.parse(query);
  }

  private static Form form(HttpRequest request) {
    try {
      return Form.parse(request.body());
    } catch (RuntimeException e) {
      return Form.EMPTY;
    }
  }

  private static @Nullable String cookieValue(HttpRequest request, String name) {
    for (String header : request.headers().all("Cookie")) {
      for (String pair : header.split(";", -1)) {
        int separator = pair.indexOf('=');
        if (separator == -1) {
          continue;
        }
        if (pair.substring(0, separator).strip().equals(name)) {
          return pair.substring(separator + 1).strip();
        }
      }
    }
    return null;
  }

  private static String origin(URI uri) {
    String scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
    String host = String.valueOf(uri.getHost()).toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    boolean defaultPort =
        port == -1
            || (scheme.equals("http") && port == 80)
            || (scheme.equals("https") && port == 443);
    return scheme + "://" + host + (defaultPort ? "" : ":" + port);
  }

  private static @Nullable String decodeSegment(String segment) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    for (int i = 0; i < segment.length(); i++) {
      char c = segment.charAt(i);
      if (c == '%') {
        // java.net.URI has already refused a malformed escape.
        bytes.write(Integer.parseInt(segment.substring(i + 1, i + 3), 16));
        i += 2;
      } else {
        byte[] encoded = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
        bytes.write(encoded, 0, encoded.length);
      }
    }
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes.toByteArray()))
          .toString();
    } catch (CharacterCodingException e) {
      return null;
    }
  }

  // ---------------------------------------------------------------- handling

  /**
   * Handles one request to the tenant. Serve it on {@link #issuer()}.
   *
   * @param request the request
   * @return the response; a path the tenant does not serve answers a 404 problem
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handle(HttpRequest request) throws InterruptedException {
    lock.lockInterruptibly();
    try {
      HttpResponse response = route(request);
      return response != null ? response : problem(404, "Not found");
    } catch (InterruptedException | RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new IllegalStateException("the fake tenant failed to answer", e);
    } finally {
      lock.unlock();
    }
  }

  /**
   * A transport that answers requests to {@link #issuer()} with {@link #handle}, without a socket:
   * give it to the {@code DirectClient} or BFF under test.
   *
   * @return the transport
   */
  public HttpTransport transport() {
    return (HttpRequest request, HttpLimits limits) -> {
      String target = origin(request.uri());
      if (!target.equals(issuer)) {
        throw new IllegalStateException(
            "FakeTenant.transport: " + target + " is not this tenant's origin (" + issuer + ")");
      }
      HttpResponse response = handle(request);
      if (response.bodyLength() > limits.maxResponseBytes()) {
        throw new HttpTransportException(
            HttpTransportException.Kind.RESPONSE_TOO_LARGE,
            "the response body is larger than " + limits.maxResponseBytes() + " bytes");
      }
      return response;
    };
  }

  /**
   * The origin this tenant answers as.
   *
   * @return the issuer
   */
  public String issuer() {
    return issuer;
  }

  private @Nullable HttpResponse route(HttpRequest request) throws Exception {
    String method = request.method().toUpperCase(Locale.ROOT);
    String path = request.uri().getRawPath();
    if (path == null || path.isEmpty()) {
      path = "/";
    }
    Route exact = routes.get(method + " " + path);
    if (exact != null) {
      return exact.answer(request, List.of());
    }
    for (Pattern3 entry : patterns) {
      if (!entry.method().equals(method)) {
        continue;
      }
      Matcher match = entry.pattern().matcher(path);
      if (!match.matches()) {
        continue;
      }
      List<String> params = new ArrayList<>();
      for (int i = 1; i <= match.groupCount(); i++) {
        String decoded = decodeSegment(match.group(i));
        if (decoded == null) {
          return null;
        }
        params.add(decoded);
      }
      return entry.route().answer(request, params);
    }
    return null;
  }

  private void pattern(String method, String regex, Route handler) {
    patterns.add(
        new Pattern3(method, Pattern.compile(regex.replace("{}", SEGMENT.pattern())), handler));
  }

  private void registerRoutes() {
    routes.put(
        "GET /.well-known/oauth-authorization-server", (r, p) -> server.handleMetadataRequest(r));
    routes.put(
        "GET /.well-known/openid-configuration", (r, p) -> server.handleOidcMetadataRequest(r));
    routes.put("GET " + AUTHORIZATION_PATH, (r, p) -> authorize(r));
    routes.put("POST " + TOKEN_PATH, (r, p) -> token(r));
    routes.put("POST " + REVOCATION_PATH, (r, p) -> revocation(r));
    routes.put("POST " + INTROSPECTION_PATH, (r, p) -> server.handleIntrospectionRequest(r));
    routes.put("GET " + USERINFO_PATH, (r, p) -> userinfo(r));
    routes.put("POST " + USERINFO_PATH, (r, p) -> userinfo(r));
    routes.put("GET " + JWKS_PATH, (r, p) -> server.handleJwksRequest(r));
    routes.put("GET /api/memberships", (r, p) -> memberships(r));
    routes.put("POST /api/check", (r, p) -> check(r));
    routes.put("POST /api/check/batch", (r, p) -> checkBatch(r));
    routes.put("GET /api/resource-grants", (r, p) -> listResourceGrants(r));

    pattern("GET", "/api/organizations", organizationApi(this::listOrganizations));
    pattern("POST", "/api/organizations", organizationApi(this::createOrganization));
    pattern("GET", "/api/organizations/offers", organizationApi(this::listOffers));
    pattern("POST", "/api/organizations/offers/{}/accept", organizationApi(this::acceptOffer));
    pattern("GET", "/api/organizations/{}", organizationApi(this::getOrganization));
    pattern("PATCH", "/api/organizations/{}", organizationApi(this::patchOrganization));
    pattern("DELETE", "/api/organizations/{}", organizationApi(this::deleteOrganization));
    pattern("GET", "/api/organizations/{}/members", organizationApi(this::listMembers));
    pattern("GET", "/api/organizations/{}/member-roles", organizationApi(this::listMemberRoles));
    pattern(
        "GET", "/api/organizations/{}/members/{}/roles", organizationApi(this::listMemberAppRoles));
    pattern(
        "POST",
        "/api/organizations/{}/members/{}/roles",
        organizationApi(this::grantMemberAppRole));
    pattern(
        "DELETE",
        "/api/organizations/{}/members/{}/roles/{}",
        organizationApi(this::revokeMemberAppRole));
    pattern(
        "DELETE", "/api/organizations/{}/members/{}/{}", organizationApi(this::revokeMembership));
    pattern("POST", "/api/organizations/{}/invitations", organizationApi(this::invite));
    pattern("GET", "/api/organizations/{}/invitations", organizationApi(this::listInvitations));
    pattern(
        "DELETE",
        "/api/organizations/{}/invitations/{}",
        organizationApi(this::withdrawInvitation));
    pattern("GET", "/api/account", accountApi(this::readAccount));
    pattern("PATCH", "/api/account", accountApi(this::patchAccount));
    pattern("GET", "/api/account/sessions", accountApi(this::listSessions));
    pattern("POST", "/api/account/sessions/revoke-others", accountApi(this::revokeOtherSessions));
    pattern("DELETE", "/api/account/sessions/{}", accountApi(this::revokeSession));
    pattern("GET", "/api/account/linked-accounts", accountApi(this::listLinkedAccounts));
    pattern("DELETE", "/api/account/linked-accounts/{}", accountApi(this::unlinkAccount));
  }

  // ---------------------------------------------------------------- callers

  /** The person a request's token is for, or the refusal to send. */
  private Object authenticated(HttpRequest request, Map<String, @Nullable Object> machineRefusal) {
    Token<FakeTenantClient, FakeTenantUser> token;
    try {
      token = resourceServer.authenticate(request);
    } catch (Exception e) {
      return authError(e);
    }
    FakeTenantUser tokenUser = token.user();
    if (tokenUser == null) {
      return problem(403, MACHINE_TOKEN_REFUSAL, machineRefusal);
    }
    FakeTenantUser user = users.getOrDefault(tokenUser.id(), tokenUser);
    Credential credential = credentials.get(token.accessToken().expose());
    String organizationId = credential == null ? null : credential.organizationId;
    return new Caller(
        user, isMember(organizationId, user.id()) ? organizationId : null, token.accessToken());
  }

  private Route organizationApi(CallerRoute handler) {
    return (request, params) -> {
      Object caller = authenticated(request, Map.of());
      if (caller instanceof HttpResponse refusal) {
        return noStore(refusal);
      }
      return noStore(handler.answer((Caller) caller, request, params));
    };
  }

  private Route accountApi(CallerRoute handler) {
    return (request, params) -> {
      Object caller = authenticated(request, PERSON_ONLY);
      if (caller instanceof HttpResponse refusal) {
        return noStore(refusal);
      }
      return noStore(handler.answer((Caller) caller, request, params));
    };
  }

  private Object machineCaller(HttpRequest request) {
    Token<FakeTenantClient, FakeTenantUser> token;
    try {
      token = resourceServer.authenticate(request);
    } catch (Exception e) {
      return authError(e);
    }
    if (token.user() != null) {
      return problem(403, USER_TOKEN_REFUSAL, Map.of("reason", "user_token"));
    }
    Scope scope = token.scope();
    List<String> scopes = new ArrayList<>();
    if (scope != null) {
      scope.forEach(scopes::add);
    }
    return new MachineCaller(token.client(), scopes);
  }

  // ---------------------------------------------------------------- authorization questions

  private Set<String> resourcePermissions(String userId, String type, String id) {
    Set<String> held = permissionsIn(userId, null);
    for (ResourceGrant entry : grants) {
      FakeTenantGrant grant = entry.grant();
      if (!grant.resourceType().equals(type) || !grant.resourceId().equals(id)) {
        continue;
      }
      FakeTenantSubject subject = grant.subject();
      boolean admits =
          subject.type() == FakeTenantSubject.Type.USER
              ? subject.id().equals(userId)
              : isMember(subject.id(), userId);
      if (admits) {
        for (String permission : grant.permissions()) {
          if (registered(permission)) {
            held.add(permission);
          }
        }
      }
    }
    return held;
  }

  private static Map<String, @Nullable Object> answer(List<String> asked, Set<String> held) {
    Map<String, @Nullable Object> results = new LinkedHashMap<>();
    for (String permission : asked) {
      results.put(permission, held.contains(permission));
    }
    return results;
  }

  private static Map<String, @Nullable Object> resourceJson(String type, @Nullable String id) {
    Map<String, @Nullable Object> resource = new LinkedHashMap<>();
    resource.put("type", type);
    if (id != null) {
      resource.put("id", id);
    }
    return resource;
  }

  private static Map<String, @Nullable Object> checkAnswer(
      String subject, @Nullable Object resource, Map<String, @Nullable Object> results) {
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("subject", subject);
    body.put("resource", resource);
    body.put("results", results);
    return body;
  }

  private HttpResponse check(HttpRequest request) {
    Object authenticated = authenticated(request, PERSON_ONLY);
    if (authenticated instanceof HttpResponse refusal) {
      return refusal;
    }
    Caller caller = (Caller) authenticated;
    Object body = jsonBody(request);
    Map<String, @Nullable Object> fields = isRecord(body) ? record(body) : Map.of();
    List<String> asked = asPermissions(fields.get("permissions"));
    if (asked == null) {
      return problem(400, "permissions is invalid");
    }
    if (!fields.containsKey("resource")) {
      String organizationId = caller.organizationId;
      return json(
          checkAnswer(
              caller.user.id(),
              organizationId != null ? resourceJson("organization", organizationId) : null,
              answer(asked, permissionsIn(caller.user.id(), organizationId))));
    }
    Object resource = fields.get("resource");
    if (!(resource instanceof Map<?, ?> map)
        || !(map.get("type") instanceof String type)
        || !(map.get("id") instanceof String id)) {
      return problem(400, "resource is invalid");
    }
    if (type.equals("organization")) {
      if (!organizations.containsKey(id)) {
        return problem(404, ORGANIZATION_NOT_FOUND);
      }
      return json(
          checkAnswer(
              caller.user.id(),
              resourceJson("organization", id),
              answer(asked, permissionsIn(caller.user.id(), id))));
    }
    if (!resourceTypes.contains(type)) {
      return problem(400, "resource.type \"" + type + "\" is not registered");
    }
    return json(
        checkAnswer(
            caller.user.id(),
            resourceJson(type, id),
            answer(asked, resourcePermissions(caller.user.id(), type, id))));
  }

  private HttpResponse checkBatch(HttpRequest request) {
    Object authenticated = authenticated(request, PERSON_ONLY);
    if (authenticated instanceof HttpResponse refusal) {
      return refusal;
    }
    Caller caller = (Caller) authenticated;
    Object body = jsonBody(request);
    Map<String, @Nullable Object> fields = isRecord(body) ? record(body) : Map.of();
    List<String> asked = asPermissions(fields.get("permissions"));
    if (asked == null) {
      return problem(400, "permissions is invalid");
    }
    Object resource = fields.get("resource");
    Object type = resource instanceof Map<?, ?> map ? map.get("type") : null;
    Object ids = resource instanceof Map<?, ?> map ? map.get("ids") : null;
    if (!(type instanceof String typeName)
        || !(ids instanceof List<?> idList)
        || idList.isEmpty()
        || idList.size() > MAX_BATCH_IDS
        || !idList.stream().allMatch(id -> id instanceof String s && !s.isEmpty())) {
      return problem(400, "resource is invalid");
    }
    if (!resourceTypes.contains(typeName)) {
      return problem(400, "resource.type \"" + typeName + "\" is not registered");
    }
    Map<String, @Nullable Object> results = new LinkedHashMap<>();
    for (Object id : idList) {
      results.put(
          (String) id, answer(asked, resourcePermissions(caller.user.id(), typeName, (String) id)));
    }
    return json(checkAnswer(caller.user.id(), resourceJson(typeName, null), results));
  }

  private HttpResponse memberships(HttpRequest request) {
    Object authenticated = authenticated(request, PERSON_ONLY);
    if (authenticated instanceof HttpResponse refusal) {
      return refusal;
    }
    Caller caller = (Caller) authenticated;
    List<Object> joined = new ArrayList<>();
    for (Organization organization : organizations.values()) {
      if (!isMember(organization.id, caller.user.id())) {
        continue;
      }
      Map<String, @Nullable Object> row = new LinkedHashMap<>();
      row.put("org_id", organization.id);
      row.put("org_slug", organization.slug);
      row.put("name", organization.name);
      row.put("roles", acceptedRoles(organization.id, caller.user.id()));
      joined.add(row);
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("memberships", joined);
    body.put("cursor", null);
    return json(body);
  }

  // ---------------------------------------------------------------- sign-in and tokens

  private @Nullable String soleOrganizationOf(String userId) {
    List<String> joined = new ArrayList<>();
    for (Organization organization : organizations.values()) {
      if (isMember(organization.id, userId)) {
        joined.add(organization.id);
      }
    }
    return joined.size() == 1 ? joined.get(0) : null;
  }

  private String requestedOrganization(String requested, String userId) {
    Organization organization = organizations.get(requested);
    if (organization == null) {
      for (Organization candidate : organizations.values()) {
        if (candidate.slug.equals(requested)) {
          organization = candidate;
          break;
        }
      }
    }
    if (organization == null || !isMember(organization.id, userId)) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, "organization is not available");
    }
    return organization.id;
  }

  private @Nullable LoginSession continuedSession(HttpRequest request, String userId) {
    String secret = cookieValue(request, LOGIN_SESSION_COOKIE);
    if (secret == null || secret.isEmpty()) {
      return null;
    }
    for (LoginSession session : loginSessions.values()) {
      if (session.secret.matches(secret) && session.userId.equals(userId)) {
        return session;
      }
    }
    return null;
  }

  private String sessionCookie(LoginSession session) {
    StringBuilder cookie =
        new StringBuilder(LOGIN_SESSION_COOKIE)
            .append('=')
            .append(session.secret.expose())
            .append("; Path=/; HttpOnly; SameSite=Lax");
    if (issuer.startsWith("https:")) {
      cookie.append("; Secure");
    }
    return cookie.toString();
  }

  private HttpResponse authorize(HttpRequest request) throws InterruptedException {
    ChosenSignIn chosen = signedIn;
    String requested = query(request).first("organization");
    SignIn[] issued = new SignIn[1];
    LoginSession[] started = new LoginSession[1];
    HttpResponse response =
        server.handleAuthorizeRequest(
            request,
            (authorizeRequest, authentication) -> {
              FakeTenantUser user = chosen == null ? null : users.get(chosen.userId());
              if (chosen == null || user == null) {
                return new UserAuthentication.Denied<>();
              }
              String organizationId =
                  requested != null && !requested.isEmpty()
                      ? requestedOrganization(requested, user.id())
                      : chosen.signIn().organizationId() != null
                          ? chosen.signIn().organizationId()
                          : soleOrganizationOf(user.id());
              Instant now = clock.instant();
              LoginSession continued = continuedSession(request, user.id());
              LoginSession session;
              if (continued != null) {
                continued.lastActiveAt = now;
                session = continued;
              } else {
                session =
                    new LoginSession(
                        user.id(), now, chosen.signIn().ipAddress(), chosen.signIn().userAgent());
                loginSessions.put(session.id, session);
                started[0] = session;
              }
              issued[0] = new SignIn(user.id(), organizationId, session.id);
              return UserAuthentication.SignedIn.of(user);
            },
            null);
    String location = response.headers().first("Location").orElse(null);
    if (location != null && issued[0] != null) {
      String rawQuery = URI.create(location).getRawQuery();
      String code = rawQuery == null ? null : Form.parse(rawQuery).first("code");
      if (code != null) {
        signInOfCode.put(code, issued[0]);
      }
    }
    LoginSession session = started[0];
    if (session == null) {
      return response;
    }
    return HttpResponse.of(
        response.status(),
        response.headers().toBuilder().add("Set-Cookie", sessionCookie(session)).build(),
        response.body());
  }

  private boolean isLive(String accessToken) throws Exception {
    return services.tokenService().getToken(accessToken) != null;
  }

  private interface CredentialMatch {
    boolean test(Credential credential, String accessToken);
  }

  private List<Map.Entry<String, Credential>> liveCredentials(CredentialMatch matches)
      throws Exception {
    List<Map.Entry<String, Credential>> live = new ArrayList<>();
    for (Map.Entry<String, Credential> entry : List.copyOf(credentials.entrySet())) {
      if (matches.test(entry.getValue(), entry.getKey()) && isLive(entry.getKey())) {
        live.add(entry);
      }
    }
    return live;
  }

  private void revokeBoundTo(String sessionId, @Nullable String keep) throws Exception {
    for (Map.Entry<String, Credential> entry : List.copyOf(credentials.entrySet())) {
      String accessToken = entry.getKey();
      if (!sessionId.equals(entry.getValue().boundSessionId) || accessToken.equals(keep)) {
        continue;
      }
      services.tokenService().revoke(accessToken, TokenTypeHint.ACCESS_TOKEN);
      credentials.remove(accessToken);
    }
  }

  private void endSession(String sessionId) throws Exception {
    loginSessions.remove(sessionId);
    revokeBoundTo(sessionId, null);
  }

  private void endSessionsOfRevoked(List<Map.Entry<String, Credential>> wereLive) throws Exception {
    for (Map.Entry<String, Credential> entry : wereLive) {
      if (isLive(entry.getKey())) {
        continue;
      }
      credentials.remove(entry.getKey());
      String bound = entry.getValue().boundSessionId;
      if (bound != null) {
        endSession(bound);
      }
    }
  }

  private HttpResponse token(HttpRequest request) throws Exception {
    Form body = form(request);
    String organizationId = body.first("organization_id");
    if (organizationId != null
        && !organizationId.isEmpty()
        && !"refresh_token".equals(body.first("grant_type"))) {
      Map<String, @Nullable Object> error = new LinkedHashMap<>();
      error.put("error", "invalid_request");
      error.put("error_description", ORGANIZATION_ID_REFUSAL);
      return HttpResponse.of(
          400,
          HttpHeaders.of(
              "Content-Type",
              "application/json",
              "Cache-Control",
              "no-store",
              "Pragma",
              "no-cache"),
          Json.write(error));
    }
    String code = body.first("code");
    String refreshToken = body.first("refresh_token");
    SignIn signIn =
        code != null
            ? signInOfCode.get(code)
            : refreshToken != null ? signInOfRefreshToken.get(refreshToken) : null;
    if (signIn != null) {
      pendingIssuance.put(signIn.userId, new Issuance(signIn.organizationId, signIn.sessionId));
    }
    try {
      List<Map.Entry<String, Credential>> family =
          refreshToken != null && signIn != null
              ? liveCredentials((credential, accessToken) -> credential.signIn == signIn)
              : List.of();
      HttpResponse response = server.handleTokenRequest(request);
      if (response.status() != 200) {
        endSessionsOfRevoked(family);
        return response;
      }
      if (signIn != null) {
        LoginSession session =
            signIn.sessionId == null ? null : loginSessions.get(signIn.sessionId);
        if (session != null) {
          session.lastActiveAt = clock.instant();
        }
        Map<String, @Nullable Object> issued = Json.parseObject(response.body());
        String accessToken = (String) issued.get("access_token");
        String newRefreshToken = issued.get("refresh_token") instanceof String s ? s : null;
        Credential credential = accessToken == null ? null : credentials.get(accessToken);
        if (credential != null) {
          credential.signIn = signIn;
          credential.refreshToken = newRefreshToken;
        }
        if (newRefreshToken != null) {
          signInOfRefreshToken.put(newRefreshToken, signIn);
        }
        if (code != null && credential != null && credential.boundSessionId != null) {
          revokeBoundTo(credential.boundSessionId, accessToken);
        }
      }
      return response;
    } finally {
      if (signIn != null) {
        pendingIssuance.remove(signIn.userId);
      }
    }
  }

  private HttpResponse revocation(HttpRequest request) throws Exception {
    String value = form(request).first("token");
    List<Map.Entry<String, Credential>> presented =
        value != null
            ? liveCredentials((credential, accessToken) ->
                accessToken.equals(value) || value.equals(credential.refreshToken))
            : List.of();
    HttpResponse response = server.handleRevocationRequest(request);
    endSessionsOfRevoked(presented);
    return response;
  }

  private HttpResponse userinfo(HttpRequest request) throws InterruptedException {
    try {
      Token<FakeTenantClient, FakeTenantUser> token = resourceServer.authenticate(request);
      if (token.user() == null) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.ACCESS_DENIED, "client credentials have no end user");
      }
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return authError(e);
    }
    return server.handleUserInfoRequest(request);
  }

  // ---------------------------------------------------------------- organization API

  private static Map<String, @Nullable Object> organizationJson(Organization organization) {
    Map<String, @Nullable Object> row = new LinkedHashMap<>();
    row.put("id", organization.id);
    row.put("name", organization.name);
    row.put("slug", organization.slug);
    row.put("metadata", organization.metadata);
    row.put("createdAt", iso(organization.createdAt));
    row.put("updatedAt", iso(organization.updatedAt));
    row.put("deletedAt", null);
    return row;
  }

  private static Map<String, @Nullable Object> grantJson(MembershipGrant grant) {
    Map<String, @Nullable Object> row = new LinkedHashMap<>();
    row.put("id", grant.id);
    row.put("organizationId", grant.organizationId);
    row.put("role", grant.role);
    row.put("userId", grant.userId);
    row.put("invitedByUserId", grant.invitedByUserId);
    row.put("acceptedAt", iso(grant.acceptedAt));
    row.put("returnTo", grant.returnTo);
    row.put("createdAt", iso(grant.createdAt));
    row.put("updatedAt", iso(grant.updatedAt));
    row.put("deletedAt", null);
    return row;
  }

  private static Map<String, @Nullable Object> invitationJson(Invitation invitation) {
    Map<String, @Nullable Object> row = new LinkedHashMap<>();
    row.put("id", invitation.id);
    row.put("organizationId", invitation.organizationId);
    row.put("email", invitation.email);
    row.put("role", invitation.role);
    row.put("invitedByUserId", invitation.invitedByUserId);
    row.put("expiresAt", iso(invitation.expiresAt));
    row.put("acceptedAt", iso(invitation.acceptedAt));
    row.put("acceptedByUserId", invitation.acceptedByUserId);
    row.put("returnTo", invitation.returnTo);
    row.put("createdAt", iso(invitation.createdAt));
    row.put("updatedAt", iso(invitation.updatedAt));
    row.put("deletedAt", iso(invitation.deletedAt));
    return row;
  }

  private List<Map<String, @Nullable Object>> roleVocabulary() {
    List<Map<String, @Nullable Object>> roles = new ArrayList<>();
    for (int i = 0; i < BUILT_IN_ROLE_SLUGS.size(); i++) {
      Map<String, @Nullable Object> role = new LinkedHashMap<>();
      role.put("slug", BUILT_IN_ROLE_SLUGS.get(i));
      role.put("name", BUILT_IN_ROLE_NAMES.get(i));
      roles.add(role);
    }
    for (DefinedRole defined : definedRoles.values()) {
      Map<String, @Nullable Object> role = new LinkedHashMap<>();
      role.put("id", defined.id);
      role.put("slug", defined.slug);
      role.put("name", defined.name);
      roles.add(role);
    }
    return roles;
  }

  private String roleName(String slug) {
    for (Map<String, @Nullable Object> role : roleVocabulary()) {
      if (slug.equals(role.get("slug"))) {
        return (String) Objects.requireNonNull(role.get("name"));
      }
    }
    return slug;
  }

  private static boolean isBuiltInRole(String slug) {
    return BUILT_IN_ROLE_SLUGS.contains(slug);
  }

  private static String roleSlugOf(List<String> permissions) {
    List<String> parts = new ArrayList<>();
    for (String permission : permissions) {
      String part =
          permission
              .toLowerCase(Locale.ROOT)
              .replaceAll("[^a-z0-9]+", "-")
              .replaceAll("^-+|-+$", "");
      if (!part.isEmpty()) {
        parts.add(part);
      }
    }
    String slug = String.join("-", parts);
    return slug.isEmpty() ? "grant" : slug;
  }

  private MembershipGrant newGrant(
      Organization organization,
      String userId,
      String role,
      @Nullable String invitedByUserId,
      @Nullable Instant acceptedAt,
      @Nullable String returnTo) {
    MembershipGrant grant =
        new MembershipGrant(
            organization.id, userId, role, invitedByUserId, acceptedAt, returnTo, clock.instant());
    organization.grants.add(grant);
    return grant;
  }

  private static @Nullable MembershipGrant grantOf(
      Organization organization, String userId, String role) {
    for (MembershipGrant grant : organization.grants) {
      if (grant.userId.equals(userId) && grant.role.equals(role)) {
        return grant;
      }
    }
    return null;
  }

  private MembershipGrant acceptGrant(MembershipGrant grant) {
    Instant now = clock.instant();
    grant.acceptedAt = now;
    grant.updatedAt = now;
    grant.returnTo = null;
    return grant;
  }

  private MembershipGrant grantAccepted(
      Organization organization, String userId, String role, @Nullable String invitedByUserId) {
    MembershipGrant existing = grantOf(organization, userId, role);
    if (existing != null && existing.acceptedAt != null) {
      return existing;
    }
    if (existing != null) {
      return acceptGrant(existing);
    }
    return newGrant(organization, userId, role, invitedByUserId, clock.instant(), null);
  }

  private Object readableOrganization(Caller caller, String organizationId) {
    Organization organization = organizations.get(organizationId);
    return organization != null && isMember(organization.id, caller.user.id())
        ? organization
        : problem(404, ORGANIZATION_NOT_FOUND);
  }

  private Object managedOrganization(Caller caller, String organizationId) {
    Organization organization = organizations.get(organizationId);
    return organization != null && holdsAny(organization.id, caller.user.id(), MANAGER_ROLES)
        ? organization
        : problem(404, ORGANIZATION_NOT_FOUND);
  }

  private @Nullable HttpResponse ownerTierRefusal(
      Organization organization, Caller caller, String role) {
    return role.equals(OWNER) && !holdsAny(organization.id, caller.user.id(), List.of(OWNER))
        ? problem(403, "Only an owner of this organization can offer or revoke its owner role.")
        : null;
  }

  private @Nullable String resolveReturnTo(String value) {
    if (value.length() > RETURN_TO_MAX_LENGTH || CONTROL_CHARACTERS.matcher(value).find()) {
      return null;
    }
    if (value.startsWith("/")) {
      String path = ReturnTo.safe(value, "");
      return path.isEmpty() ? null : path;
    }
    try {
      URI uri = new URI(value);
      String scheme = uri.getScheme();
      if (scheme == null || uri.getHost() == null) {
        return null;
      }
      String lower = scheme.toLowerCase(Locale.ROOT);
      if ((lower.equals("https") || lower.equals("http"))
          && redirectOrigins.contains(origin(uri))) {
        String path = uri.getRawPath();
        return origin(uri)
            + (path == null || path.isEmpty() ? "/" : path)
            + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery())
            + (uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment());
      }
      return null;
    } catch (java.net.URISyntaxException e) {
      return null;
    }
  }

  private @Nullable FakeTenantUser userByEmail(String email) {
    for (FakeTenantUser user : users.values()) {
      String address = user.email();
      if (address != null && address.toLowerCase(Locale.ROOT).equals(email)) {
        return user;
      }
    }
    return null;
  }

  private void endAppRoles(String organizationId, @Nullable String userId) {
    appRoles.removeIf(a ->
        a.organizationId().equals(organizationId) && (userId == null || a.userId().equals(userId)));
  }

  private void endMembershipStanding(Organization organization, String userId) {
    endAppRoles(organization.id, userId);
    organization.permissions.remove(userId);
    organization.grants.removeIf(grant -> grant.userId.equals(userId) && grant.acceptedAt == null);
    FakeTenantUser user = users.get(userId);
    String email =
        user == null || user.email() == null ? null : user.email().toLowerCase(Locale.ROOT);
    if (email == null) {
      return;
    }
    Instant now = clock.instant();
    for (Invitation invitation : invitations.values()) {
      if (invitation.organizationId.equals(organization.id)
          && invitation.email.equals(email)
          && invitation.acceptedAt == null
          && invitation.deletedAt == null) {
        invitation.deletedAt = now;
        invitation.updatedAt = now;
      }
    }
  }

  private HttpResponse listOrganizations(Caller caller, HttpRequest request, List<String> params) {
    List<Map<String, @Nullable Object>> rows = new ArrayList<>();
    for (Organization organization : organizations.values()) {
      if (isMember(organization.id, caller.user.id())) {
        rows.add(organizationJson(organization));
      }
    }
    return json(page(rows, request));
  }

  private HttpResponse slugTaken() {
    return problem(
        409,
        "An organization with this slug already exists",
        Map.of("constraint", "organizations_tenant_slug_unique"));
  }

  private HttpResponse createOrganization(Caller caller, HttpRequest request, List<String> params) {
    Object parsed = jsonBody(request);
    if (!isRecord(parsed)) {
      return problem(400, "Invalid organization");
    }
    Map<String, @Nullable Object> body = record(parsed);
    String nameRefusal = nameProblem(body.get("name"));
    if (nameRefusal != null) {
      return invalid("name", nameRefusal);
    }
    String slugRefusal = slugProblem(body.get("slug"));
    if (slugRefusal != null) {
      return invalid("slug", slugRefusal);
    }
    String metadataRefusal =
        body.containsKey("metadata") ? metadataProblem(body.get("metadata")) : null;
    if (metadataRefusal != null) {
      return invalid("metadata", metadataRefusal);
    }
    String slug = (String) Objects.requireNonNull(body.get("slug"));
    for (Organization existing : organizations.values()) {
      if (existing.slug.equals(slug)) {
        return slugTaken();
      }
    }
    Organization organization =
        new Organization(
            UUID.randomUUID().toString(),
            slug,
            (String) Objects.requireNonNull(body.get("name")),
            clock.instant());
    if (body.containsKey("metadata")) {
      organization.metadata = record(body.get("metadata"));
    }
    organizations.put(organization.id, organization);
    grantAccepted(organization, caller.user.id(), OWNER, null);
    return json(201, organizationJson(organization));
  }

  private HttpResponse getOrganization(Caller caller, HttpRequest request, List<String> params) {
    Object organization = readableOrganization(caller, params.get(0));
    if (organization instanceof HttpResponse refusal) {
      return refusal;
    }
    return json(organizationJson((Organization) organization));
  }

  private HttpResponse patchOrganization(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    Object parsed = jsonBody(request);
    if (!isRecord(parsed)) {
      return problem(400, "Invalid organization");
    }
    Map<String, @Nullable Object> body = record(parsed);
    if (body.containsKey("name")) {
      String refusal = nameProblem(body.get("name"));
      if (refusal != null) {
        return invalid("name", refusal);
      }
    }
    if (body.containsKey("slug")) {
      String refusal = slugProblem(body.get("slug"));
      if (refusal != null) {
        return invalid("slug", refusal);
      }
      for (Organization other : organizations.values()) {
        if (other.slug.equals(body.get("slug")) && !other.id.equals(organization.id)) {
          return slugTaken();
        }
      }
    }
    if (body.containsKey("metadata")) {
      String refusal = metadataProblem(body.get("metadata"));
      if (refusal != null) {
        return invalid("metadata", refusal);
      }
    }
    if (body.containsKey("name")) {
      organization.name = (String) Objects.requireNonNull(body.get("name"));
    }
    if (body.containsKey("slug")) {
      organization.slug = (String) Objects.requireNonNull(body.get("slug"));
    }
    if (body.containsKey("metadata")) {
      organization.metadata = record(body.get("metadata"));
    }
    organization.updatedAt = clock.instant();
    return json(organizationJson(organization));
  }

  private HttpResponse deleteOrganization(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    if (!holdsAny(organization.id, caller.user.id(), List.of(OWNER))) {
      return problem(403, "Only an owner of this organization can delete it.");
    }
    List<String> held = new ArrayList<>();
    for (ResourceGrant entry : grants) {
      FakeTenantSubject subject = entry.grant().subject();
      if (subject.type() == FakeTenantSubject.Type.ORGANIZATION
          && subject.id().equals(organization.id)) {
        held.add(entry.grant().resourceType() + " " + entry.grant().resourceId());
      }
    }
    if (!held.isEmpty()) {
      return problem(
          409,
          "This organization still holds a role on "
              + String.join(", ", held.subList(0, Math.min(3, held.size())))
              + ". Revoke what it holds before deleting it.");
    }
    organizations.remove(organization.id);
    endAppRoles(organization.id, null);
    return noContent();
  }

  private HttpResponse listMembers(Caller caller, HttpRequest request, List<String> params) {
    Object readable = readableOrganization(caller, params.get(0));
    if (readable instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) readable;
    List<Map<String, @Nullable Object>> rows = new ArrayList<>();
    for (MembershipGrant grant : organization.grants) {
      if (grant.acceptedAt == null) {
        continue;
      }
      Map<String, @Nullable Object> row = grantJson(grant);
      row.remove("returnTo");
      FakeTenantUser holder = users.get(grant.userId);
      String name =
          holder == null
              ? "Unknown user"
              : holder.name() != null ? holder.name() : holder.username().orElse("Unknown user");
      row.put("name", name);
      row.put("email", holder == null ? null : holder.email());
      rows.add(row);
    }
    return json(page(rows, request));
  }

  private HttpResponse listMemberRoles(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Form query = query(request);
    if (!query.has("permission")) {
      return json(roleVocabulary());
    }
    List<String> keys = query.all("permission");
    if (keys.size() > MAX_REGISTERED_PERMISSIONS) {
      return invalid(
          "permission",
          "Name at most "
              + MAX_REGISTERED_PERMISSIONS
              + " permission keys, as many as a tenant may register");
    }
    if (keys.contains("")) {
      return invalid("permission", "Name a permission key in every permission parameter");
    }
    Set<String> named = new HashSet<>();
    for (String key : keys) {
      if (registered(key)) {
        named.add(key);
      }
    }
    Set<String> matching = new HashSet<>();
    for (DefinedRole role : definedRoles.values()) {
      if (role.permissions.stream().anyMatch(named::contains)) {
        matching.add(role.id);
      }
    }
    List<Map<String, @Nullable Object>> roles = new ArrayList<>();
    for (Map<String, @Nullable Object> role : roleVocabulary()) {
      Object id = role.get("id");
      if (id == null || matching.contains(id)) {
        roles.add(role);
      }
    }
    return json(roles);
  }

  private HttpResponse revokeMembership(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    String userId = params.get(1);
    String role = params.get(2);
    HttpResponse refusal = ownerTierRefusal(organization, caller, role);
    if (refusal != null) {
      return refusal;
    }
    MembershipGrant grant = grantOf(organization, userId, role);
    if (role.equals(OWNER)
        && grant != null
        && grant.acceptedAt != null
        && organization.grants.stream()
                .filter(g -> g.role.equals(OWNER) && g.acceptedAt != null)
                .count()
            <= 1) {
      return problem(
          409,
          "This is the organization's last owner — make someone else an owner before revoking"
              + " this membership.");
    }
    if (grant == null) {
      return problem(404, "Organization membership not found");
    }
    organization.grants.remove(grant);
    if (grant.acceptedAt != null && !isMember(organization.id, userId)) {
      endMembershipStanding(organization, userId);
    }
    return noContent();
  }

  private HttpResponse listMemberAppRoles(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    String userId = params.get(1);
    if (!isMember(organization.id, userId)) {
      return problem(404, MEMBER_NOT_FOUND);
    }
    List<DefinedRole> held = new ArrayList<>();
    for (AppRoleAssignment assignment : appRolesHeld(organization.id, userId)) {
      DefinedRole role = definedRoleById(assignment.roleId());
      if (role != null) {
        held.add(role);
      }
    }
    Collator collator = Collator.getInstance(Locale.ENGLISH);
    held.sort((a, b) -> collator.compare(a.name, b.name));
    List<Object> rows = new ArrayList<>();
    for (DefinedRole role : held) {
      Map<String, @Nullable Object> row = new LinkedHashMap<>();
      row.put("id", role.id);
      row.put("builtInRole", null);
      row.put("organizationId", null);
      row.put("slug", role.slug);
      row.put("name", role.name);
      row.put("permissions", role.permissions.stream().filter(this::registered).toList());
      rows.add(row);
    }
    return json(rows);
  }

  private HttpResponse grantMemberAppRole(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    String userId = params.get(1);
    Object parsed = jsonBody(request);
    if (!isRecord(parsed)
        || !(record(parsed).get("roleId") instanceof String roleId)
        || roleId.isEmpty()) {
      return invalid("roleId", "A role id is required");
    }
    if (!isMember(organization.id, userId)) {
      return problem(404, MEMBER_NOT_FOUND);
    }
    DefinedRole role = definedRoleById(roleId);
    if (role == null) {
      return problem(404, "organization role not found");
    }
    AppRoleAssignment held = null;
    for (AppRoleAssignment assignment : appRolesHeld(organization.id, userId)) {
      if (assignment.roleId().equals(role.id)) {
        held = assignment;
      }
    }
    AppRoleAssignment assignment =
        held != null
            ? held
            : new AppRoleAssignment(UUID.randomUUID().toString(), organization.id, userId, role.id);
    if (held == null) {
      appRoles.add(assignment);
    }
    Map<String, @Nullable Object> row = new LinkedHashMap<>();
    row.put("id", assignment.id());
    row.put("subjectId", userId);
    row.put("subjectRole", null);
    row.put("roleId", role.id);
    row.put("builtInRole", null);
    row.put("scopeType", "organization");
    row.put("scopeId", organization.id);
    row.put("created", held == null);
    return json(201, row);
  }

  private HttpResponse revokeMemberAppRole(
      Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    String userId = params.get(1);
    String roleId = params.get(2);
    if (BUILT_IN_APP_ROLES.contains(roleId)) {
      String who = roleId.equals(OWNER) ? "Only an owner" : "Only an admin or owner";
      return problem(403, who + " can grant or revoke " + roleId + " access.");
    }
    AppRoleAssignment held = null;
    for (AppRoleAssignment assignment : appRolesHeld(organization.id, userId)) {
      if (assignment.roleId().equals(roleId)) {
        held = assignment;
      }
    }
    if (held == null) {
      return problem(404, "role assignment not found");
    }
    appRoles.remove(held);
    return noContent();
  }

  private HttpResponse invite(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    Object parsed = jsonBody(request);
    if (!isRecord(parsed)) {
      return problem(400, "Invalid invitation");
    }
    Map<String, @Nullable Object> body = record(parsed);
    if (!(body.get("email") instanceof String rawEmail) || !EMAIL.matcher(rawEmail).matches()) {
      return invalid("email", "Enter a valid email address");
    }
    String slugRefusal = slugProblem(body.get("role"));
    if (slugRefusal != null) {
      return invalid("role", slugRefusal);
    }
    Object rawReturnTo = body.get("return_to");
    if (body.containsKey("return_to") && (!(rawReturnTo instanceof String s) || s.isEmpty())) {
      return invalid("return_to", "return_to must be a non-empty string");
    }
    String email = rawEmail.toLowerCase(Locale.ROOT);
    String role = (String) Objects.requireNonNull(body.get("role"));
    HttpResponse refusal = ownerTierRefusal(organization, caller, role);
    if (refusal != null) {
      return refusal;
    }
    String returnTo = rawReturnTo instanceof String s ? resolveReturnTo(s) : null;
    if (rawReturnTo instanceof String && returnTo == null) {
      return invalid(
          "return_to",
          "return_to must be a path on this tenant's host or an absolute URL on the origin of a"
              + " redirect URI registered on one of its live applications");
    }
    for (Invitation invitation : invitations.values()) {
      if (invitation.organizationId.equals(organization.id)
          && invitation.email.equals(email)
          && invitation.role.equals(role)
          && invitation.acceptedAt == null
          && invitation.deletedAt == null) {
        return problem(
            409,
            email
                + " was already invited to the "
                + role
                + " role. Withdraw that invitation before sending another.");
      }
    }
    boolean defined = roleVocabulary().stream().anyMatch(entry -> role.equals(entry.get("slug")));
    HttpResponse undefinedRole =
        defined ? null : invalid("role", "The role \"" + role + "\" is not defined");
    FakeTenantUser subject = userByEmail(email);
    if (subject != null) {
      if (grantOf(organization, subject.id(), role) != null) {
        return problem(
            409,
            "That person already holds the " + role + " role.",
            Map.of("constraint", "organization_memberships_unique"));
      }
      if (undefinedRole != null) {
        return undefinedRole;
      }
      MembershipGrant membership =
          newGrant(organization, subject.id(), role, caller.user.id(), null, returnTo);
      Map<String, @Nullable Object> out = new LinkedHashMap<>();
      out.put("status", "membership");
      out.put("membership", grantJson(membership));
      return json(201, out);
    }
    if (undefinedRole != null) {
      return undefinedRole;
    }
    Invitation invitation =
        new Invitation(organization.id, email, role, caller.user.id(), returnTo, clock.instant());
    invitations.put(invitation.id, invitation);
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    out.put("status", "invitation");
    out.put("invitation", invitationJson(invitation));
    return json(201, out);
  }

  private HttpResponse listInvitations(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    String status = query(request).first("status");
    String filter = status == null ? "" : status;
    if (!List.of("", "outstanding", "unaccepted").contains(filter)) {
      return invalid("status", "status must be outstanding or unaccepted");
    }
    Instant now = clock.instant();
    List<Map<String, @Nullable Object>> rows = new ArrayList<>();
    for (Invitation invitation : invitations.values()) {
      if (invitation.organizationId.equals(organization.id)
          && invitation.deletedAt == null
          && (filter.isEmpty() || invitation.acceptedAt == null)
          && (!filter.equals("outstanding") || invitation.expiresAt.isAfter(now))) {
        rows.add(invitationJson(invitation));
      }
    }
    return json(page(rows, request));
  }

  private HttpResponse withdrawInvitation(Caller caller, HttpRequest request, List<String> params) {
    Object managed = managedOrganization(caller, params.get(0));
    if (managed instanceof HttpResponse refusal) {
      return refusal;
    }
    Organization organization = (Organization) managed;
    Invitation invitation = invitations.get(params.get(1));
    if (invitation == null
        || !invitation.organizationId.equals(organization.id)
        || invitation.acceptedAt != null
        || invitation.deletedAt != null) {
      return problem(404, "Organization invitation not found");
    }
    invitation.deletedAt = clock.instant();
    invitation.updatedAt = invitation.deletedAt;
    return noContent();
  }

  private List<MembershipGrant> pendingGrantsOf(String userId) {
    List<MembershipGrant> pending = new ArrayList<>();
    for (Organization organization : organizations.values()) {
      for (MembershipGrant grant : organization.grants) {
        if (grant.userId.equals(userId) && grant.acceptedAt == null) {
          pending.add(grant);
        }
      }
    }
    return pending;
  }

  private HttpResponse listOffers(Caller caller, HttpRequest request, List<String> params) {
    String email = caller.user.email();
    String unverifiedEmail = email != null && !caller.user.emailVerified() ? email : null;
    String address = email == null ? null : email.toLowerCase(Locale.ROOT);
    Instant now = clock.instant();
    List<Object> offers = new ArrayList<>();
    for (MembershipGrant grant : pendingGrantsOf(caller.user.id())) {
      addOffer(offers, grant.id, grant.organizationId, grant.role);
    }
    if (address != null && unverifiedEmail == null) {
      for (Invitation invitation : invitations.values()) {
        if (invitation.email.equals(address)
            && invitation.acceptedAt == null
            && invitation.deletedAt == null
            && invitation.expiresAt.isAfter(now)) {
          addOffer(offers, invitation.id, invitation.organizationId, invitation.role);
        }
      }
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("offers", offers);
    body.put("unverifiedEmail", unverifiedEmail);
    return json(body);
  }

  private void addOffer(List<Object> offers, String id, String organizationId, String role) {
    Organization organization = organizations.get(organizationId);
    if (organization == null) {
      return;
    }
    Map<String, @Nullable Object> offer = new LinkedHashMap<>();
    offer.put("id", id);
    offer.put("organizationName", organization.name);
    offer.put("roleName", roleName(role));
    offers.add(offer);
  }

  private static HttpResponse status(String status) {
    return json(Map.of("status", status));
  }

  private HttpResponse acceptOffer(Caller caller, HttpRequest request, List<String> params) {
    String offerId = params.get(0);
    Invitation invitation = invitations.get(offerId);
    if (invitation != null && invitation.acceptedAt == null && invitation.deletedAt == null) {
      String email = caller.user.email();
      if (email == null
          || !caller.user.emailVerified()
          || !email.toLowerCase(Locale.ROOT).equals(invitation.email)) {
        return status("wrong-account");
      }
      if (!invitation.expiresAt.isAfter(clock.instant())) {
        return status("expired");
      }
      Organization organization = organizations.get(invitation.organizationId);
      if (organization == null) {
        return status("invalid");
      }
      invitation.acceptedAt = clock.instant();
      invitation.acceptedByUserId = caller.user.id();
      invitation.updatedAt = invitation.acceptedAt;
      MembershipGrant membership =
          grantAccepted(
              organization, caller.user.id(), invitation.role, invitation.invitedByUserId);
      Map<String, @Nullable Object> body = new LinkedHashMap<>();
      body.put("status", "accepted");
      body.put("membership", grantJson(membership));
      return json(body);
    }
    MembershipGrant offered = null;
    for (MembershipGrant grant : pendingGrantsOf(caller.user.id())) {
      if (grant.id.equals(offerId)) {
        offered = grant;
        break;
      }
    }
    if (offered == null) {
      return status("invalid");
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("status", "accepted");
    body.put("membership", grantJson(acceptGrant(offered)));
    return json(body);
  }

  // ---------------------------------------------------------------- account API

  private HttpResponse readAccount(Caller caller, HttpRequest request, List<String> params) {
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("userMetadata", userMetadata.getOrDefault(caller.user.id(), Map.of()));
    return json(body);
  }

  private HttpResponse patchAccount(Caller caller, HttpRequest request, List<String> params) {
    Object parsed = jsonBody(request);
    if (!isRecord(parsed)
        || record(parsed).size() != 1
        || !record(parsed).containsKey("userMetadata")) {
      return problem(400, "Only userMetadata may be written here");
    }
    Object incoming = record(parsed).get("userMetadata");
    String incomingRefusal = metadataProblem(incoming);
    if (incomingRefusal != null) {
      return invalid("userMetadata", incomingRefusal);
    }
    Map<String, @Nullable Object> merged =
        new LinkedHashMap<>(userMetadata.getOrDefault(caller.user.id(), Map.of()));
    for (Map.Entry<String, @Nullable Object> entry : record(incoming).entrySet()) {
      if (entry.getValue() == null) {
        merged.remove(entry.getKey());
      } else {
        merged.put(entry.getKey(), entry.getValue());
      }
    }
    String result = metadataProblem(merged);
    if (result != null) {
      return invalid("userMetadata", result);
    }
    userMetadata.put(caller.user.id(), merged);
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("userMetadata", merged);
    return json(body);
  }

  private @Nullable String currentSessionOf(Caller caller) {
    Credential credential = credentials.get(caller.accessToken.expose());
    String sessionId = credential == null ? null : credential.sessionId;
    return sessionId != null && loginSessions.containsKey(sessionId) ? sessionId : null;
  }

  private HttpResponse listSessions(Caller caller, HttpRequest request, List<String> params) {
    String current = currentSessionOf(caller);
    List<LoginSession> mine = new ArrayList<>();
    for (LoginSession session : loginSessions.values()) {
      if (session.userId.equals(caller.user.id())) {
        mine.add(session);
      }
    }
    mine.sort(
        Comparator.comparing((LoginSession s) -> !s.id.equals(current))
            .thenComparing(s -> s.lastActiveAt, Comparator.reverseOrder()));
    List<Object> sessions = new ArrayList<>();
    for (LoginSession session : mine) {
      Map<String, @Nullable Object> row = new LinkedHashMap<>();
      row.put("id", session.id);
      row.put("createdAt", iso(session.createdAt));
      row.put("lastActiveAt", iso(session.lastActiveAt));
      row.put("ipAddress", session.ipAddress);
      row.put("userAgent", session.userAgent);
      row.put("current", session.id.equals(current));
      sessions.add(row);
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("sessions", sessions);
    return json(body);
  }

  private HttpResponse revokeSession(Caller caller, HttpRequest request, List<String> params)
      throws Exception {
    if (!isEmptyBody(request)) {
      return problem(400, "The request body must be empty");
    }
    String sessionId = params.get(0);
    if (sessionId.equals(currentSessionOf(caller))) {
      return problem(
          409,
          "This is your current session — use sign out instead.",
          Map.of("reason", "current_session"));
    }
    LoginSession session = loginSessions.get(sessionId);
    if (session == null || !session.userId.equals(caller.user.id())) {
      return problem(404, "Session not found.");
    }
    endSession(sessionId);
    return noContent();
  }

  private HttpResponse revokeOtherSessions(Caller caller, HttpRequest request, List<String> params)
      throws Exception {
    if (!isEmptyBody(request)) {
      return problem(400, "The request body must be empty");
    }
    String current = currentSessionOf(caller);
    if (current == null) {
      return problem(409, "Session not found.", Map.of("reason", "current_session_required"));
    }
    List<String> others = new ArrayList<>();
    for (LoginSession session : loginSessions.values()) {
      if (session.userId.equals(caller.user.id()) && !session.id.equals(current)) {
        others.add(session.id);
      }
    }
    for (String id : others) {
      endSession(id);
    }
    return json(Map.of("revoked", others.size()));
  }

  private List<LinkedAccount> linkedAccountsOf(String userId) {
    return linkedAccounts.values().stream().filter(a -> a.userId().equals(userId)).toList();
  }

  private HttpResponse listLinkedAccounts(Caller caller, HttpRequest request, List<String> params) {
    List<Object> identities = new ArrayList<>();
    for (LinkedAccount account : linkedAccountsOf(caller.user.id())) {
      Map<String, @Nullable Object> row = new LinkedHashMap<>();
      row.put("id", account.id());
      row.put("provider", account.provider());
      row.put("displayName", account.displayName());
      row.put("email", account.email());
      row.put("createdAt", iso(account.createdAt()));
      identities.add(row);
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("identities", identities);
    body.put("hasPassword", caller.user.hasPassword());
    body.put("connectable", List.of());
    return json(body);
  }

  private HttpResponse unlinkAccount(Caller caller, HttpRequest request, List<String> params) {
    if (!isEmptyBody(request)) {
      return problem(400, "Only an empty request body is accepted");
    }
    LinkedAccount account = linkedAccounts.get(params.get(0));
    if (account == null || !account.userId().equals(caller.user.id())) {
      return problem(404, "Connected account not found.");
    }
    boolean othersRemain = linkedAccountsOf(caller.user.id()).size() > 1;
    if (!othersRemain && !caller.user.hasPassword()) {
      return problem(
          409,
          "This is your only way to sign in. Set a password or connect another provider before"
              + " disconnecting it.",
          Map.of("reason", "last_method"));
    }
    linkedAccounts.remove(account.id());
    return noContent();
  }

  // ---------------------------------------------------------------- resource grants

  private Map<String, @Nullable Object> resourceGrantJson(ResourceGrant entry) {
    FakeTenantSubject subject = entry.grant().subject();
    FakeTenantUser holder =
        subject.type() == FakeTenantSubject.Type.USER ? users.get(subject.id()) : null;
    Organization organization =
        subject.type() == FakeTenantSubject.Type.ORGANIZATION
            ? organizations.get(subject.id())
            : null;
    Map<String, @Nullable Object> row = new LinkedHashMap<>();
    row.put("id", entry.id());
    row.put("subjectType", subject.type().value());
    row.put("subjectId", subject.id());
    row.put("subjectRole", null);
    row.put(
        "subjectName",
        holder != null
            ? (holder.name() != null ? holder.name() : holder.username().orElse(null))
            : organization != null ? organization.name : null);
    row.put("subjectActive", holder != null || organization != null);
    row.put("roleId", entry.roleId());
    row.put("builtInRole", isBuiltInRole(entry.role()) ? entry.role() : null);
    row.put("roleSlug", entry.role());
    row.put("roleName", roleName(entry.role()));
    return row;
  }

  private HttpResponse listResourceGrants(HttpRequest request) {
    Object machine = machineCaller(request);
    if (machine instanceof HttpResponse refusal) {
      return noStore(refusal);
    }
    MachineCaller caller = (MachineCaller) machine;
    if (!caller.scopes().contains(ORGANIZATIONS_READ)
        || !caller
            .client()
            .machinePermissions()
            .contains(FakeTenantMachinePermission.RESOURCE_GRANTS_READ)) {
      return noStore(problem(404, "Not found"));
    }
    Form params = query(request);
    String type = params.first("type");
    String id = params.first("id");
    if (type == null
        || type.isEmpty()
        || type.length() > RESOURCE_TYPE_MAX_LENGTH
        || id == null
        || id.isEmpty()
        || id.length() > RESOURCE_ID_MAX_LENGTH
        || ASCII_CONTROL_CHARACTERS.matcher(id).find()) {
      return noStore(invalid("resource", "Pass the resource as `type` and `id` query parameters."));
    }
    if (!resourceTypes.contains(type)) {
      return noStore(
          invalid("type", "No resource type \"" + type + "\" is registered for this tenant."));
    }
    List<Map<String, @Nullable Object>> listed = new ArrayList<>();
    for (ResourceGrant entry : grants) {
      if (entry.grant().resourceType().equals(type) && entry.grant().resourceId().equals(id)) {
        listed.add(resourceGrantJson(entry));
      }
    }
    Collator collator = Collator.getInstance(Locale.ENGLISH);
    listed.sort((a, b) -> collator.compare((String) a.get("roleName"), (String) b.get("roleName")));
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("resource", resourceJson(type, id));
    body.put("grants", listed);
    return noStore(json(body));
  }

  // ---------------------------------------------------------------- seeding

  private <T extends @Nullable Object> T locked(LockedWork<T> work) {
    lock.lock();
    try {
      return work.run();
    } catch (RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new IllegalStateException(e);
    } finally {
      lock.unlock();
    }
  }

  @FunctionalInterface
  private interface LockedWork<T extends @Nullable Object> {
    T run() throws Exception;
  }

  /**
   * Registers an application.
   *
   * @param client the application
   * @throws IllegalArgumentException on a duplicate id, or for a {@code client_credentials}
   *     application that states no {@link FakeTenantClient#scopes()} allowlist
   */
  public void addClient(FakeTenantClient client) {
    Objects.requireNonNull(client, "client");
    locked(() -> {
      if (client.grants().contains(GrantType.Standard.CLIENT_CREDENTIALS)
          && client.scopes() == null) {
        throw new IllegalArgumentException(UNSTATED_ALLOWLIST);
      }
      if (services.clientService().get(client.id()) != null) {
        throw new IllegalArgumentException("client \"" + client.id() + "\" already exists");
      }
      services.clientService().register(client, client.secret(), null);
      if (client.secret() != null) {
        confidentialClients.add(client.id());
      }
      for (String uri : client.redirectUris()) {
        try {
          URI parsed = new URI(uri);
          if (parsed.getScheme() != null && parsed.getHost() != null) {
            redirectOrigins.add(origin(parsed));
          }
        } catch (java.net.URISyntaxException e) {
          // An unparseable redirect URI names no origin.
        }
      }
      return null;
    });
  }

  /**
   * Adds a person.
   *
   * @param user the person
   * @throws IllegalArgumentException on a duplicate id or username
   */
  public void addUser(FakeTenantUser user) {
    Objects.requireNonNull(user, "user");
    locked(() -> {
      String username = user.username().orElseThrow();
      if (users.containsKey(user.id())) {
        throw new IllegalArgumentException("user \"" + user.id() + "\" already exists");
      }
      for (FakeTenantUser existing : users.values()) {
        if (existing.username().orElseThrow().equals(username)) {
          throw new IllegalArgumentException("username \"" + username + "\" is taken");
        }
      }
      services.userService().register(user, username, Secret.of(UUID.randomUUID().toString()));
      users.put(user.id(), user);
      userMetadata.put(user.id(), new LinkedHashMap<>(user.userMetadata()));
      return null;
    });
  }

  /**
   * Adds an organization.
   *
   * @param organization the organization
   * @throws IllegalArgumentException on a duplicate id
   */
  public void addOrganization(FakeTenantOrganization organization) {
    Objects.requireNonNull(organization, "organization");
    locked(() -> {
      if (organizations.containsKey(organization.id())) {
        throw new IllegalArgumentException(
            "Organization \"" + organization.id() + "\" already exists");
      }
      String name = organization.name();
      organizations.put(
          organization.id(),
          new Organization(
              organization.id(),
              organization.slug(),
              name != null ? name : organization.slug(),
              clock.instant()));
      return null;
    });
  }

  /**
   * Makes a person a {@code member} of an organization holding no permissions of its own. See
   * {@link #addMember(String, String, FakeTenantMembership)}.
   *
   * @param organizationId the organization
   * @param userId the person
   * @throws IllegalArgumentException when the organization does not exist
   */
  public void addMember(String organizationId, String userId) {
    addMember(organizationId, userId, FakeTenantMembership.member());
  }

  /**
   * Makes a person a member of an organization, replacing earlier membership grants, including
   * pending grants. Email-address invitations remain.
   *
   * @param organizationId the organization
   * @param userId the person
   * @param membership the roles and permissions the membership holds
   * @throws IllegalArgumentException when the organization does not exist
   */
  public void addMember(String organizationId, String userId, FakeTenantMembership membership) {
    Objects.requireNonNull(membership, "membership");
    locked(() -> {
      Organization organization = organizations.get(organizationId);
      if (organization == null) {
        throw new IllegalArgumentException(
            "Organization \"" + organizationId + "\" does not exist");
      }
      organization.grants.removeIf(grant -> grant.userId.equals(userId));
      List<String> roles = membership.roles().isEmpty() ? DEFAULT_ROLES : membership.roles();
      for (String role : new LinkedHashSet<>(roles)) {
        newGrant(organization, userId, role, null, clock.instant(), null);
      }
      organization.permissions.put(userId, membership.permissions());
      return null;
    });
  }

  /**
   * Ends a membership, with the application roles it held there, and removes the person's pending
   * membership grants. Email-address invitations remain. From then on introspection and {@code
   * /api/check} stop answering for that organization on credentials issued in it, and UserInfo
   * drops its {@code org_*} claims; a JWT access token already minted keeps its claims until it
   * expires.
   *
   * @param organizationId the organization
   * @param userId the person
   */
  public void removeMember(String organizationId, String userId) {
    locked(() -> {
      Organization organization = organizations.get(organizationId);
      if (organization == null) {
        return null;
      }
      organization.grants.removeIf(grant -> grant.userId.equals(userId));
      organization.permissions.remove(userId);
      endAppRoles(organizationId, userId);
      return null;
    });
  }

  /**
   * Defines a tenant-wide role beside the built-in tiers, so invitations may offer it, {@code
   * member-roles} lists it, and an organization's manager may grant it to a member. Defining a slug
   * again changes its name and permissions and keeps its id.
   *
   * @param role the role
   * @return its id
   * @throws IllegalArgumentException on a built-in slug, on an id another role holds, on a new id
   *     for a slug already defined, and on a key {@link #deregisterPermission} removed
   */
  public String defineOrganizationRole(FakeTenantOrganizationRole role) {
    Objects.requireNonNull(role, "role");
    return locked(() -> {
      String slug = role.slug();
      if (isBuiltInRole(slug)) {
        throw new IllegalArgumentException("\"" + slug + "\" is a built-in organization role");
      }
      DefinedRole existing = definedRoles.get(slug);
      String id = role.id();
      if (id != null && existing != null && !id.equals(existing.id)) {
        throw new IllegalArgumentException(
            "Role \"" + slug + "\" already has the id \"" + existing.id + "\"");
      }
      String roleId =
          id != null ? id : existing != null ? existing.id : UUID.randomUUID().toString();
      DefinedRole holder = definedRoleById(roleId);
      if (holder != null && !holder.slug.equals(slug)) {
        throw new IllegalArgumentException(
            "Role id \"" + roleId + "\" belongs to \"" + holder.slug + "\"");
      }
      for (String key : role.permissions()) {
        if (!registered(key)) {
          throw new IllegalArgumentException("Permission \"" + key + "\" is not registered");
        }
      }
      String name = role.name();
      definedRoles.put(
          slug, new DefinedRole(roleId, slug, name != null ? name : slug, role.permissions()));
      return roleId;
    });
  }

  /**
   * Removes a permission key from the tenant's registry, as an administrator deleting it does.
   * Every role, person, membership and grant naming the key keeps it but confers it no more, and
   * {@code member-roles} no longer lists a role for it under {@code ?permission=}. The removal
   * lasts for the fake's life, so name a key you deregister nowhere afterwards.
   *
   * @param key the permission key
   */
  public void deregisterPermission(String key) {
    Objects.requireNonNull(key, "key");
    locked(() -> deregisteredPermissions.add(key));
  }

  /**
   * Registers a resource type, so {@code /api/check} accepts it.
   *
   * @param type the type
   */
  public void registerResourceType(String type) {
    Objects.requireNonNull(type, "type");
    locked(() -> resourceTypes.add(type));
  }

  /**
   * Adds a resource grant, which {@code /api/check} answers from and {@code GET
   * /api/resource-grants} lists.
   *
   * @param grant the grant
   */
  public void grant(FakeTenantGrant grant) {
    Objects.requireNonNull(grant, "grant");
    locked(() -> {
      String named = grant.role();
      String role = named != null ? named : roleSlugOf(grant.permissions());
      String roleId = null;
      if (!isBuiltInRole(role)) {
        DefinedRole defined = definedRoles.get(role);
        roleId =
            defined != null
                ? defined.id
                : resourceRoleIds.computeIfAbsent(role, slug -> UUID.randomUUID().toString());
      }
      grants.add(new ResourceGrant(grant, UUID.randomUUID().toString(), role, roleId));
      return null;
    });
  }

  /**
   * Links an external account to a person, as the account API lists it.
   *
   * @param userId the person
   * @param account the account
   * @return the linked account's id
   * @throws IllegalArgumentException when the person does not exist
   */
  public String linkAccount(String userId, FakeTenantLinkedAccount account) {
    Objects.requireNonNull(account, "account");
    return locked(() -> {
      if (!users.containsKey(userId)) {
        throw new IllegalArgumentException("User \"" + userId + "\" does not exist");
      }
      String displayName = account.displayName();
      LinkedAccount linked =
          new LinkedAccount(
              UUID.randomUUID().toString(),
              userId,
              account.provider(),
              displayName != null ? displayName : account.provider(),
              account.email(),
              clock.instant());
      linkedAccounts.put(linked.id(), linked);
      return linked.id();
    });
  }

  /**
   * Chooses who the next authorization requests authenticate as, picking no organization. See
   * {@link #signInAs(String, FakeTenantSignIn)}.
   *
   * @param userId the person, or {@code null} for nobody, which answers {@code access_denied}
   */
  public void signInAs(@Nullable String userId) {
    signInAs(userId, FakeTenantSignIn.none());
  }

  /**
   * Chooses who the next authorization requests authenticate as, until called again. With nobody
   * chosen, authorize answers {@code access_denied}.
   *
   * <p>Each authorization request is a sign-in that starts a new login session, which the account
   * API lists, and sets a cookie naming it on the tenant's origin. A request that sends that cookie
   * back, as the same browser does, continues the session instead while it is live and belongs to
   * the person chosen. When a first-party application signs in again in a session it continues, the
   * credentials the session issued before are revoked.
   *
   * @param userId the person, or {@code null} for nobody
   * @param signIn how the sign-in resolves
   */
  public void signInAs(@Nullable String userId, FakeTenantSignIn signIn) {
    Objects.requireNonNull(signIn, "signIn");
    locked(() -> {
      signedIn = userId == null ? null : new ChosenSignIn(userId, signIn);
      return null;
    });
  }

  /**
   * Mints an access token without the browser flow, for testing an API directly: JWT or opaque as
   * the client is registered. It belongs to no login session.
   *
   * @param request what to mint
   * @return the access token
   * @throws IllegalArgumentException when the client or user does not exist
   */
  public Secret issueAccessToken(FakeTenantTokenRequest request) {
    Objects.requireNonNull(request, "request");
    return locked(() -> {
      FakeTenantClient client = services.clientService().get(request.clientId());
      FakeTenantUser user = users.get(request.userId());
      if (client == null) {
        throw new IllegalArgumentException("Client \"" + request.clientId() + "\" does not exist");
      }
      if (user == null) {
        throw new IllegalArgumentException("User \"" + request.userId() + "\" does not exist");
      }
      String scope = request.scope();
      String organizationId = request.organizationId();
      pendingIssuance.put(
          user.id(),
          new Issuance(
              organizationId != null ? organizationId : soleOrganizationOf(user.id()), null));
      try {
        IssuedToken<FakeTenantClient, FakeTenantUser> issued =
            Grants.generateToken(
                new GrantSettings(false, clock),
                services.tokenPolicy(),
                services.tokenGenerator(),
                GenerateTokenRequest.<FakeTenantClient, FakeTenantUser>builder(client)
                    .user(user)
                    .scope(Scope.parse(scope != null ? scope : "openid"))
                    .build());
        services.tokenService().save(issued.token());
        return issued.token().accessToken();
      } finally {
        pendingIssuance.remove(user.id());
      }
    });
  }

  @Override
  public String toString() {
    return "FakeTenant[issuer=" + issuer + "]";
  }
}
