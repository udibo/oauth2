package com.udibo.oauth2.cli;

import com.udibo.oauth2.AuthenticationContext;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ClientTokenSizes;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.EndSessionResult;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.JwtTokenGenerator;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.PasswordGrantServices;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.ReturnTo;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.cli.IdpConfig.DevClient;
import com.udibo.oauth2.cli.IdpConfig.DevUser;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.MemoryUserService;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * The development identity provider: a real {@link AuthorizationServer} over the in-memory
 * services, with a sign-in page, an optional consent screen, RP-initiated logout, CORS for the
 * configured clients' origins, and a test-control surface under {@code /__admin/}.
 *
 * <p>Guardrails: the admin endpoints require a startup token in a custom header (so a browser must
 * preflight and a drive-by page cannot); on loopback, a request whose {@code Host} is not this
 * server is refused (DNS rebinding); the issuer is pinned at startup; the sign-in and consent forms
 * carry single-use tokens; and the pages forbid framing and scripts.
 */
final class DevIdentityProvider {
  static final String SESSION_COOKIE = "dev_idp_session";
  static final String CONSENT_COOKIE = "dev_idp_consent";
  static final long CONSENT_LIFETIME_SECONDS = 120;
  static final long FORM_TOKEN_LIFETIME_SECONDS = 600;
  static final int MAX_FORM_TOKENS = 1000;
  static final int MIN_ADMIN_TOKEN_LENGTH = 16;
  static final String ADMIN_TOKEN_HEADER = "x-admin-token";
  static final long REAUTHENTICATION_WINDOW_SECONDS = 600;

  private static final Set<String> CORS_PATHS =
      Set.of(
          "/.well-known/openid-configuration",
          "/.well-known/oauth-authorization-server",
          "/token",
          "/revoke",
          "/userinfo",
          "/jwks");
  private static final Map<String, String> CLAIM_SCOPE = claimScopes();

  /** The services every grant of the provider reads. */
  record Services(
      MemoryClientService<DevClient, DevUser> clientService,
      MemoryTokenStore<DevClient, DevUser> tokenService,
      TokenPolicy<DevClient, DevUser> tokenPolicy,
      TokenGenerator<DevClient, DevUser> tokenGenerator,
      MemoryAuthorizationCodeService<DevClient, DevUser> authorizationCodeService,
      MemoryUserService<DevUser> userService)
      implements AuthorizationCodeGrantServices<DevClient, DevUser>,
          RefreshTokenGrantServices<DevClient, DevUser>,
          PasswordGrantServices<DevClient, DevUser> {}

  private record Session(String userId, Instant authTime, @Nullable String signedInFor) {}

  private record Consent(
      String userId, String clientId, String returnTo, Instant createdAt, boolean approved) {}

  private record FormToken(
      String purpose, Instant createdAt, @Nullable String sessionId, @Nullable String returnTo) {}

  /** Everything {@code /__admin/reset} drops. */
  private static final class State {
    final AuthorizationServer<DevClient, DevUser, Services> server;
    final Services services;
    final Map<String, Session> sessions = new ConcurrentHashMap<>();
    final Map<String, Consent> consents = new ConcurrentHashMap<>();
    final LinkedHashMap<String, FormToken> formTokens = new LinkedHashMap<>();

    State(AuthorizationServer<DevClient, DevUser, Services> server, Services services) {
      this.server = server;
      this.services = services;
    }
  }

  private final IdpConfig config;
  private final StaticSigningKeyProvider signingKeys;
  private final String issuer;
  private final Secret adminToken;
  private final Clock clock;
  private final boolean quickSignIn;
  private final @Nullable Set<String> allowedHosts;
  private final Set<String> corsOrigins;
  private final Map<String, DevUser> usersByName = new LinkedHashMap<>();
  private volatile State state;

  DevIdentityProvider(
      IdpConfig config,
      StaticSigningKeyProvider signingKeys,
      String issuer,
      Secret adminToken,
      Clock clock,
      boolean quickSignIn,
      @Nullable Set<String> allowedHosts)
      throws CommandException {
    this.config = config;
    this.signingKeys = signingKeys;
    this.issuer = issuer;
    this.adminToken = adminToken;
    this.clock = clock;
    this.quickSignIn = quickSignIn;
    this.allowedHosts = allowedHosts;
    this.corsOrigins = config.corsOriginSet();
    for (DevUser user : config.users) {
      usersByName.put(user.name(), user);
    }
    this.state = createState();
  }

  String issuer() {
    return issuer;
  }

  private static Map<String, String> claimScopes() {
    Map<String, String> scopes = new LinkedHashMap<>();
    for (String claim :
        List.of(
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at")) {
      scopes.put(claim, "profile");
    }
    scopes.put("email", "email");
    scopes.put("email_verified", "email");
    scopes.put("address", "address");
    scopes.put("phone_number", "phone");
    scopes.put("phone_number_verified", "phone");
    return Map.copyOf(scopes);
  }

  /**
   * The claims a token for {@code scope} may carry: each standard claim only when the scope OpenID
   * Connect Core §5.4 maps it to was granted, and every non-standard claim whatever the scope.
   */
  static Map<String, @Nullable Object> claimsForScope(
      Map<String, @Nullable Object> claims, @Nullable Scope scope) {
    Map<String, @Nullable Object> released = new LinkedHashMap<>();
    for (Map.Entry<String, @Nullable Object> claim : claims.entrySet()) {
      String required = CLAIM_SCOPE.get(claim.getKey());
      if (required == null || (scope != null && scope.contains(required))) {
        released.put(claim.getKey(), claim.getValue());
      }
    }
    return released;
  }

  /** {@code sub} and every claim a seeded user carries, sorted. */
  static List<String> claimsSupported(List<DevUser> users) {
    Set<String> names = new TreeSet<>();
    names.add("sub");
    for (DevUser user : users) {
      names.addAll(user.profile().keySet());
    }
    return List.copyOf(names);
  }

  /**
   * Refuses a client whose requested algorithms have no key, or whose tokens for a seeded user
   * would exceed their size budget.
   */
  static void assertClientsCanBeSigned(IdpConfig config, StaticSigningKeyProvider signingKeys)
      throws CommandException {
    List<SigningAlgorithm> available = signingKeys.signingAlgorithms();
    for (DevClient client : config.clients) {
      for (Object[] pair :
          new Object[][] {
            {client.idTokenAlg(), "ID tokens"}, {client.accessTokenAlg(), "access tokens"}
          }) {
        SigningAlgorithm alg = (SigningAlgorithm) pair[0];
        if (alg != null && !available.contains(alg)) {
          throw new CommandException(
              "client "
                  + client.id()
                  + " asks for "
                  + alg
                  + " "
                  + pair[1]
                  + ", but the provider has no "
                  + alg
                  + " signing key; add one to \"signingKey\" or \"signingAlgorithms\"");
        }
      }
      String audience = client.jwtAudience();
      boolean idToken =
          client.grantNames().stream().anyMatch(grant -> !grant.equals("client_credentials"));
      for (DevUser user : config.users) {
        Map<String, Object> claims = new LinkedHashMap<>();
        user.profile().forEach((name, value) -> claims.put(name, value == null ? "" : value));
        ClientTokenSizes.Options.Builder options =
            ClientTokenSizes.Options.builder(
                    signingKeys,
                    config.issuer != null ? config.issuer : "http://" + config.hostname + ":65535")
                .subject(user.id())
                .idTokenClaims(claims);
        if (!idToken) {
          options.withoutIdToken();
        }
        if (audience != null) {
          options.audience(audience);
        }
        try {
          ClientTokenSizes.check(client, options.build());
        } catch (Exception e) {
          throw new CommandException(e.getMessage() + " for user " + user.id());
        }
      }
    }
  }

  private State createState() throws CommandException {
    MemoryUserService<DevUser> userService = MemoryUserService.create();
    MemoryClientService<DevClient, DevUser> clientService = MemoryClientService.create(userService);
    MemoryAuthorizationCodeService<DevClient, DevUser> codes =
        MemoryAuthorizationCodeService.create(
            clock, com.udibo.oauth2.AuthorizationCodeService.DEFAULT_LIFETIME);
    MemoryTokenStore<DevClient, DevUser> tokens = MemoryTokenStore.create(codes, clock);
    Duration lifetime = Duration.ofSeconds(config.accessTokenLifetime);
    TokenPolicy<DevClient, DevUser> policy =
        DefaultTokenPolicy.<DevClient, DevUser>builder()
            .clock(clock)
            .accessTokenLifetime(lifetime)
            .build();
    Map<String, TokenGenerator<DevClient, DevUser>> jwt = new LinkedHashMap<>();
    for (DevClient client : config.clients) {
      String audience = client.jwtAudience();
      if (audience != null) {
        jwt.put(
            client.id(),
            JwtTokenGenerator.<DevClient, DevUser>builder(signingKeys, issuer)
                .audience(audience)
                .lifetime(lifetime)
                .clock(clock)
                .build());
      }
    }
    TokenGenerator<DevClient, DevUser> opaque = TokenGenerator.opaque();
    TokenGenerator<DevClient, DevUser> generator =
        new TokenGenerator<>() {
          @Override
          public Secret generateAccessToken(
              com.udibo.oauth2.AccessTokenRequest<DevClient, DevUser> request) throws Exception {
            TokenGenerator<DevClient, DevUser> chosen = jwt.get(request.client().id());
            return (chosen == null ? opaque : chosen).generateAccessToken(request);
          }

          @Override
          public Secret generateRefreshToken(
              com.udibo.oauth2.RefreshTokenRequest<DevClient, DevUser> request) throws Exception {
            return opaque.generateRefreshToken(request);
          }
        };
    Services services = new Services(clientService, tokens, policy, generator, codes, userService);
    AuthorizationServerContext<Services> context =
        AuthorizationServerContext.builder(services).issuer(issuer).build();
    AuthorizationServer.Builder<DevClient, DevUser, Services> builder =
        AuthorizationServer.<DevClient, DevUser, Services>builder(context).clock(clock);
    boolean refresh = config.grants.getOrDefault("refresh_token", false);
    if (config.grants.getOrDefault("authorization_code", false)) {
      builder.grant(
          AuthorizationCodeGrant.<DevClient, DevUser>builder()
              .allowRefreshToken(refresh)
              .requirePkce(config.requirePkce)
              .clock(clock)
              .build());
    }
    if (config.grants.getOrDefault("client_credentials", false)) {
      builder.grant(ClientCredentialsGrant.<DevClient, DevUser>builder().clock(clock).build());
    }
    if (refresh) {
      builder.grant(RefreshTokenGrant.<DevClient, DevUser>builder().clock(clock).build());
    }
    if (config.grants.getOrDefault("password", false)) {
      builder.grant(
          PasswordGrant.<DevClient, DevUser>builder()
              .allowRefreshToken(refresh)
              .clock(clock)
              .build());
    }
    State[] holder = new State[1];
    builder
        .scopesSupported(config.scopesSupported)
        .claimsSupported(claimsSupported(config.users))
        .signingKeys(signingKeys)
        .userClaims((user, scope, client, authentication) -> claimsForScope(user.profile(), scope))
        .endSession(context2 -> {
          String sessionId = readCookie(context2.request(), SESSION_COOKIE);
          if (sessionId != null) {
            holder[0].sessions.remove(sessionId);
          }
          return EndSessionResult.of(
              HttpHeaders.of("Set-Cookie", cookie(SESSION_COOKIE, "", 0L)), null);
        });
    AuthorizationServer<DevClient, DevUser, Services> server;
    try {
      server = builder.build();
    } catch (RuntimeException e) {
      throw new CommandException(String.valueOf(e.getMessage()));
    }
    for (DevUser user : config.users) {
      userService.register(user, user.name(), user.password());
    }
    for (DevClient client : config.clients) {
      clientService.register(client, client.secret(), client.ownerUserId());
    }
    State created = new State(server, services);
    holder[0] = created;
    return created;
  }

  // ---------------------------------------------------------------- HTTP helpers

  static @Nullable String readCookie(HttpRequest request, String name) {
    for (String header : request.headers().all("cookie")) {
      for (String entry : header.split(";", -1)) {
        int separator = entry.indexOf('=');
        if (separator < 0) {
          continue;
        }
        if (entry.substring(0, separator).trim().equals(name)) {
          String value = entry.substring(separator + 1).trim();
          try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
          } catch (IllegalArgumentException e) {
            return value;
          }
        }
      }
    }
    return null;
  }

  static String cookie(String name, String value, @Nullable Long maxAge) {
    StringBuilder out =
        new StringBuilder(name)
            .append('=')
            .append(URLEncoder.encode(value, StandardCharsets.UTF_8))
            .append("; Path=/; HttpOnly; SameSite=Lax");
    if (maxAge != null) {
      out.append("; Max-Age=").append(maxAge);
    }
    return out.toString();
  }

  private static HttpResponse redirect(String location, String... headers) {
    HttpHeaders.Builder builder = HttpHeaders.of(headers).toBuilder();
    builder.set("Location", location);
    return HttpResponse.of(303, builder.build(), "");
  }

  static HttpResponse json(@Nullable Object body, int status, String... headers) {
    HttpHeaders.Builder builder = HttpHeaders.of(headers).toBuilder();
    builder.set("Content-Type", "application/json");
    builder.set("Cache-Control", "no-store");
    return HttpResponse.of(status, builder.build(), Json.write(body));
  }

  static HttpResponse jsonError(int status, String message) {
    return json(Map.of("error", message), status);
  }

  private static HttpResponse withSecurityHeaders(HttpResponse response) {
    HttpHeaders.Builder headers = response.headers().toBuilder();
    headers.set("X-Content-Type-Options", "nosniff");
    String type = response.headers().first("content-type").orElse("");
    if (type.startsWith("text/html") && !response.headers().contains("content-security-policy")) {
      for (int i = 0; i < IdpPages.SECURITY_HEADERS.size(); i += 2) {
        headers.set(IdpPages.SECURITY_HEADERS.get(i), IdpPages.SECURITY_HEADERS.get(i + 1));
      }
    }
    return HttpResponse.of(response.status(), headers.build(), response.body());
  }

  private static String pathAndQuery(HttpRequest request) {
    String query = request.uri().getRawQuery();
    return request.uri().getRawPath() + (query == null || query.isEmpty() ? "" : "?" + query);
  }

  private static boolean sameReturnTo(String a, String b) {
    URI base = URI.create("http://idp.invalid/");
    try {
      URI left = base.resolve(a);
      URI right = base.resolve(b);
      return java.util.Objects.equals(left.getRawPath(), right.getRawPath())
          && java.util.Objects.equals(left.getRawQuery(), right.getRawQuery())
          && java.util.Objects.equals(left.getRawAuthority(), right.getRawAuthority());
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  private static Form formBody(HttpRequest request) throws CommandException {
    String type = request.headers().first("content-type").orElse("").toLowerCase(Locale.ROOT);
    if (!type.startsWith("application/x-www-form-urlencoded")) {
      throw new CommandException("the body must be application/x-www-form-urlencoded");
    }
    return Form.parse(request.body());
  }

  private static Map<String, @Nullable Object> jsonBody(HttpRequest request)
      throws CommandException {
    String text = new String(request.body(), StandardCharsets.UTF_8);
    if (text.isBlank()) {
      return Map.of();
    }
    try {
      return Json.parseObject(request.body());
    } catch (Json.JsonException e) {
      throw new CommandException("body must be a JSON object");
    }
  }

  // ---------------------------------------------------------------- Routing

  /**
   * Answers one request.
   *
   * @throws InterruptedException when the thread is interrupted
   */
  HttpResponse handle(HttpRequest request) throws InterruptedException {
    return withSecurityHeaders(answer(request));
  }

  private HttpResponse answer(HttpRequest request) throws InterruptedException {
    Set<String> hosts = allowedHosts;
    if (hosts != null) {
      String host = request.headers().first("host").orElse("").toLowerCase(Locale.ROOT);
      if (!hosts.contains(host)) {
        return jsonError(
            421,
            "this server does not answer for host "
                + Json.write(host)
                + "; use its issuer or the address it is bound to");
      }
    }
    String path = request.uri().getRawPath();
    if (!CORS_PATHS.contains(path)) {
      return route(request, path);
    }
    String origin = request.headers().first("origin").orElse(null);
    boolean allowed = origin != null && corsOrigins.contains(origin);
    if (origin != null
        && request.method().equals("OPTIONS")
        && request.headers().contains("access-control-request-method")) {
      return preflight(origin, allowed);
    }
    HttpResponse routed = route(request, path);
    HttpHeaders.Builder headers = routed.headers().toBuilder();
    headers.add("Vary", "Origin");
    if (allowed && origin != null) {
      headers.set("Access-Control-Allow-Origin", origin);
    }
    return HttpResponse.of(routed.status(), headers.build(), routed.body());
  }

  private static HttpResponse preflight(String origin, boolean allowed) {
    if (!allowed) {
      return json(
          Map.of(
              "error",
              "origin "
                  + origin
                  + " is not allowed; register a redirect URI on it or list it in"
                  + " \"corsOrigins\""),
          403,
          "Vary",
          "Origin");
    }
    return HttpResponse.of(
        204,
        HttpHeaders.of(
            "Cache-Control",
            "no-store",
            "Vary",
            "Origin",
            "Access-Control-Allow-Origin",
            origin,
            "Access-Control-Allow-Methods",
            "GET, POST",
            "Access-Control-Allow-Headers",
            "authorization, content-type",
            "Access-Control-Max-Age",
            "600"),
        "");
  }

  private @Nullable HttpResponse rejectUnauthorizedAdmin(HttpRequest request) {
    if (request.headers().contains("origin")) {
      return jsonError(
          403,
          "the admin API refuses browser cross-origin requests; call it from your test runner");
    }
    String presented = request.headers().first(ADMIN_TOKEN_HEADER).orElse(null);
    if (presented == null || presented.isEmpty() || !adminToken.matches(presented)) {
      return jsonError(
          401,
          "the admin API requires the "
              + ADMIN_TOKEN_HEADER
              + " header; its value is printed at startup");
    }
    if (request.method().equals("POST")) {
      String type = request.headers().first("content-type").orElse("").toLowerCase(Locale.ROOT);
      if (!type.startsWith("application/json")) {
        return jsonError(415, "the admin API requires content-type: application/json");
      }
    }
    return null;
  }

  private static @Nullable AuthorizationServerEndpoint endpoint(String path) {
    for (AuthorizationServerEndpoint endpoint : AuthorizationServerEndpoint.values()) {
      if (endpoint.path().equals(path)) {
        return endpoint;
      }
    }
    return null;
  }

  private HttpResponse route(HttpRequest request, String path) throws InterruptedException {
    String method = request.method();
    if (path.startsWith("/__admin/")) {
      HttpResponse rejected = rejectUnauthorizedAdmin(request);
      if (rejected != null) {
        return rejected;
      }
    }
    State current = state;
    AuthorizationServerEndpoint endpoint = endpoint(path);
    if (endpoint != null
        && endpoint != AuthorizationServerEndpoint.END_SESSION
        && !endpoint.methods().contains(method)) {
      return HttpResponse.of(
          405,
          HttpHeaders.of(
              "Allow", String.join(", ", endpoint.methods()), "Cache-Control", "no-store"),
          "");
    }
    try {
      return switch (path) {
        case "/" -> IdpPages.html(IdpPages.status(issuer, config.users, config.clients), 200);
        case "/authorize" -> authorize(current, request);
        case "/token" -> current.server.handleTokenRequest(request);
        case "/revoke" -> current.server.handleRevocationRequest(request);
        case "/introspect" -> current.server.handleIntrospectionRequest(request);
        case "/userinfo" -> current.server.handleUserInfoRequest(request);
        case "/jwks" -> current.server.handleJwksRequest(request);
        case "/.well-known/openid-configuration" ->
            current.server.handleOidcMetadataRequest(request);
        case "/.well-known/oauth-authorization-server" ->
            current.server.handleMetadataRequest(request);
        case "/login" ->
            method.equals("POST")
                ? loginSubmission(current, request)
                : IdpPages.html(
                    loginPage(current, ReturnTo.safe(query(request, "return_to")), null), 200);
        case "/consent" ->
            method.equals("POST")
                ? consentSubmission(current, request)
                : jsonError(405, "method must be POST");
        case "/end_session", "/logout" -> endSession(current, request);
        case "/__admin/reset" -> {
          if (!method.equals("POST")) {
            yield jsonError(405, "method must be POST");
          }
          state = createState();
          yield json(Map.of("reset", true), 200);
        }
        case "/__admin/session" ->
            method.equals("POST")
                ? adminSession(current, request)
                : jsonError(405, "method must be POST");
        case "/__admin/tokens" ->
            method.equals("POST")
                ? adminTokens(current, request)
                : jsonError(405, "method must be POST");
        case "/__admin/state" -> adminState(current);
        default -> jsonError(404, "no route for " + path);
      };
    } catch (CommandException | OAuth2Exception e) {
      return jsonError(400, String.valueOf(e.getMessage()));
    }
  }

  private static @Nullable String query(HttpRequest request, String name) {
    String raw = request.uri().getRawQuery();
    return raw == null ? null : Form.parse(raw).first(name);
  }

  // ---------------------------------------------------------------- Sign-in and consent

  private String issueFormToken(State current, FormToken token) {
    synchronized (current.formTokens) {
      Instant oldest = token.createdAt().minusSeconds(FORM_TOKEN_LIFETIME_SECONDS);
      Iterator<Map.Entry<String, FormToken>> entries = current.formTokens.entrySet().iterator();
      while (entries.hasNext()) {
        Map.Entry<String, FormToken> entry = entries.next();
        if (!entry.getValue().createdAt().isBefore(oldest)
            && current.formTokens.size() < MAX_FORM_TOKENS) {
          break;
        }
        entries.remove();
      }
      String id = Crypto.randomToken(16);
      current.formTokens.put(id, token);
      return id;
    }
  }

  private @Nullable FormToken takeFormToken(State current, @Nullable String id) {
    if (id == null || id.isEmpty()) {
      return null;
    }
    FormToken token;
    synchronized (current.formTokens) {
      token = current.formTokens.remove(id);
    }
    if (token == null) {
      return null;
    }
    long age = clock.instant().getEpochSecond() - token.createdAt().getEpochSecond();
    return age <= FORM_TOKEN_LIFETIME_SECONDS ? token : null;
  }

  private String loginPage(State current, String returnTo, @Nullable String error) {
    String token = issueFormToken(current, new FormToken("login", clock.instant(), null, null));
    return IdpPages.login(returnTo, config.users, quickSignIn, token, error);
  }

  private @Nullable Session currentSession(State current, HttpRequest request) {
    String id = readCookie(request, SESSION_COOKIE);
    return id == null ? null : current.sessions.get(id);
  }

  private @Nullable DevUser currentUser(State current, HttpRequest request) {
    Session session = currentSession(current, request);
    return session == null ? null : current.services.userService().get(session.userId());
  }

  private HttpResponse authorize(State current, HttpRequest request) throws InterruptedException {
    HttpRequest asGet;
    try {
      asGet = current.server.authorizeRequestAsGet(request);
    } catch (OAuth2Exception e) {
      return current.server.handleAuthorizeRequest(
          request, (r, a) -> new UserAuthentication.Denied<>(), null);
    }
    String returnTo = pathAndQuery(asGet);
    UserAuthenticator<DevClient, DevUser> authenticate =
        (r, authentication) -> {
          Session session = currentSession(current, asGet);
          DevUser user =
              session == null ? null : current.services.userService().get(session.userId());
          if (session != null && user != null) {
            Instant now = clock.instant();
            AuthenticationContext context =
                new AuthenticationContext(session.authTime(), null, List.of());
            boolean reauthenticated =
                returnTo.equals(session.signedInFor())
                    && now.getEpochSecond() - session.authTime().getEpochSecond()
                        <= REAUTHENTICATION_WINDOW_SECONDS;
            if (authentication.authentication().satisfiedBy(context, reauthenticated, now)) {
              return new UserAuthentication.SignedIn<>(user, null, context, reauthenticated, null);
            }
          }
          return new UserAuthentication.Reply<>(
              IdpPages.html(loginPage(current, returnTo, null), 200));
        };
    ConsentHandler<DevClient, DevUser> consent =
        config.consent.equals("prompt")
            ? (client, scope, user, authentication) ->
                promptConsent(current, asGet, returnTo, client, scope)
            : (client, scope, user, authentication) -> new ConsentDecision.Approved(null);
    return current.server.handleAuthorizeRequest(asGet, authenticate, consent);
  }

  private ConsentDecision promptConsent(
      State current,
      HttpRequest request,
      String returnTo,
      DevClient client,
      @Nullable Scope requestedScope) {
    String sessionId = readCookie(request, SESSION_COOKIE);
    DevUser user = currentUser(current, request);
    if (user == null || sessionId == null) {
      return new ConsentDecision.Declined();
    }
    String decisionId = readCookie(request, CONSENT_COOKIE);
    Consent decision = decisionId == null ? null : current.consents.remove(decisionId);
    if (decision != null
        && decision.userId().equals(user.id())
        && decision.clientId().equals(client.id())
        && sameReturnTo(decision.returnTo(), returnTo)
        && clock.instant().getEpochSecond() - decision.createdAt().getEpochSecond()
            <= CONSENT_LIFETIME_SECONDS) {
      return decision.approved()
          ? new ConsentDecision.Approved(null)
          : new ConsentDecision.Declined();
    }
    String token =
        issueFormToken(current, new FormToken("consent", clock.instant(), sessionId, returnTo));
    return new ConsentDecision.Reply(
        IdpPages.html(
            IdpPages.consent(
                client.id(),
                requestedScope == null ? null : requestedScope.toString(),
                user.name(),
                returnTo,
                token),
            200));
  }

  private HttpResponse loginSubmission(State current, HttpRequest request) throws CommandException {
    Form form = formBody(request);
    String returnTo = ReturnTo.safe(form.first("return_to"));
    String quick = form.first("as");
    FormToken token = takeFormToken(current, form.first("form_token"));
    if (token == null || !token.purpose().equals("login")) {
      return IdpPages.html(
          loginPage(
              current,
              returnTo,
              "This sign-in form expired or was not issued by this server. Sign in again."),
          403);
    }
    DevUser user = null;
    String error = null;
    if (quick != null && !quick.isEmpty()) {
      if (!quickSignIn) {
        error =
            "One-click sign-in is off because this server is not bound to loopback. Enter the"
                + " password.";
      } else {
        user = usersByName.get(quick);
        if (user == null) {
          error = "No seeded user named \"" + quick + "\".";
        }
      }
    } else {
      String username = form.first("username");
      String password = form.first("password");
      user =
          username != null && password != null
              ? current.services.userService().getAuthenticated(username, password)
              : null;
      if (user == null) {
        error = "Unknown username or password.";
      }
    }
    if (user == null) {
      return IdpPages.html(loginPage(current, returnTo, error), 401);
    }
    String sessionId = Crypto.randomToken(16);
    current.sessions.put(sessionId, new Session(user.id(), now(), returnTo));
    return redirect(returnTo, "Set-Cookie", cookie(SESSION_COOKIE, sessionId, null));
  }

  private Instant now() {
    return Instant.ofEpochSecond(clock.instant().getEpochSecond());
  }

  private HttpResponse consentSubmission(State current, HttpRequest request)
      throws CommandException {
    DevUser user = currentUser(current, request);
    if (user == null) {
      return redirect("/login");
    }
    Form form = formBody(request);
    String returnTo = ReturnTo.safe(form.first("return_to"));
    URI target = URI.create("http://idp.invalid/").resolve(returnTo);
    String rawQuery = target.getRawQuery();
    String clientId = rawQuery == null ? null : Form.parse(rawQuery).first("client_id");
    if (!"/authorize".equals(target.getRawPath()) || clientId == null || clientId.isEmpty()) {
      return IdpPages.html(
          IdpPages.message("Invalid consent request", "Start again from your app."), 400);
    }
    FormToken token = takeFormToken(current, form.first("form_token"));
    String sessionId = readCookie(request, SESSION_COOKIE);
    if (token == null
        || !token.purpose().equals("consent")
        || sessionId == null
        || !sessionId.equals(token.sessionId())
        || token.returnTo() == null
        || !sameReturnTo(token.returnTo(), returnTo)) {
      return IdpPages.html(
          IdpPages.message(
              "Consent form expired",
              "This consent form expired or was not issued for this request. Start again from"
                  + " your app."),
          403);
    }
    String decisionId = Crypto.randomToken(16);
    current.consents.put(
        decisionId,
        new Consent(
            user.id(), clientId, returnTo, now(), "approve".equals(form.first("decision"))));
    return redirect(
        returnTo, "Set-Cookie", cookie(CONSENT_COOKIE, decisionId, CONSENT_LIFETIME_SECONDS));
  }

  private HttpResponse endSession(State current, HttpRequest request) throws InterruptedException {
    String raw =
        request.method().equals("POST")
            ? new String(request.body(), StandardCharsets.UTF_8)
            : request.uri().getRawQuery();
    Form params = raw == null ? Form.EMPTY : Form.parse(raw);
    String requested = params.first("post_logout_redirect_uri");
    StringBuilder query = new StringBuilder();
    for (Map.Entry<String, String> pair : params.pairs()) {
      if (query.length() > 0) {
        query.append('&');
      }
      query.append(formEncode(pair.getKey())).append('=').append(formEncode(pair.getValue()));
    }
    URI uri = request.uri();
    URI get =
        URI.create(
            uri.getScheme()
                + "://"
                + uri.getRawAuthority()
                + "/end_session"
                + (query.length() == 0 ? "" : "?" + query));
    HttpHeaders.Builder headers = request.headers().toBuilder();
    headers.remove("content-type");
    headers.remove("content-length");
    headers.remove("transfer-encoding");
    HttpResponse response =
        current.server.handleEndSessionRequest(
            HttpRequest.builder("GET", get).headers(headers.build()).build());
    if (response.status() == 302) {
      return HttpResponse.of(303, response.headers(), response.body());
    }
    if (response.status() != 204) {
      return response;
    }
    HttpHeaders.Builder page = response.headers().toBuilder();
    page.set("Content-Type", "text/html; charset=utf-8");
    page.set("Cache-Control", "no-store");
    return requested != null && !requested.isEmpty()
        ? IdpPages.html(
            IdpPages.message(
                "Invalid logout request",
                "The session was dropped, but post_logout_redirect_uri must exactly match a"
                    + " redirect URI or post-logout redirect URI registered by the client the"
                    + " request names by client_id or by a valid id_token_hint."),
            400,
            page.build())
        : IdpPages.html(
            IdpPages.message("Signed out", "The session was dropped."), 200, page.build());
  }

  // ---------------------------------------------------------------- Admin

  private @Nullable DevUser requestedUser(State current, Map<String, @Nullable Object> body) {
    if (body.get("userId") instanceof String id) {
      return current.services.userService().get(id);
    }
    if (body.get("username") instanceof String name) {
      return usersByName.get(name);
    }
    return null;
  }

  private HttpResponse adminSession(State current, HttpRequest request) throws CommandException {
    DevUser user = requestedUser(current, jsonBody(request));
    if (user == null) {
      return jsonError(400, "no seeded user matched \"userId\" or \"username\"");
    }
    String sessionId = Crypto.randomToken(16);
    current.sessions.put(sessionId, new Session(user.id(), now(), null));
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("sessionId", sessionId);
    body.put("cookie", SESSION_COOKIE);
    body.put("user", Map.of("id", user.id(), "username", user.name()));
    return json(body, 200, "Set-Cookie", cookie(SESSION_COOKIE, sessionId, null));
  }

  private HttpResponse adminTokens(State current, HttpRequest request)
      throws CommandException, InterruptedException {
    Map<String, @Nullable Object> body = jsonBody(request);
    DevUser user = requestedUser(current, body);
    if (user == null) {
      return jsonError(400, "no seeded user matched \"userId\" or \"username\"");
    }
    if (!(body.get("clientId") instanceof String clientId)) {
      return jsonError(400, "\"clientId\" is required");
    }
    DevClient client = current.services.clientService().get(clientId);
    if (client == null) {
      return jsonError(400, "unknown client \"" + clientId + "\"");
    }
    if (!client.grantNames().contains("authorization_code")) {
      return jsonError(
          400, "client \"" + client.id() + "\" is not registered for the authorization_code grant");
    }
    String redirectUri =
        body.get("redirectUri") instanceof String uri
            ? uri
            : client.redirectUris().isEmpty() ? null : client.redirectUris().get(0);
    if (redirectUri == null) {
      return jsonError(400, "client \"" + client.id() + "\" has no redirect URI");
    }
    String scope =
        body.get("scope") instanceof String s ? s : String.join(" ", config.scopesSupported);
    Secret verifier = Pkce.generateCodeVerifier();
    URI uri = request.uri();
    String origin = uri.getScheme() + "://" + uri.getRawAuthority();
    String authorize =
        origin
            + "/authorize?"
            + form(
                "response_type",
                "code",
                "client_id",
                client.id(),
                "redirect_uri",
                redirectUri,
                "scope",
                scope,
                "state",
                Pkce.generateState(),
                "code_challenge",
                Pkce.codeChallenge(verifier),
                "code_challenge_method",
                "S256");
    HttpResponse authorized =
        current.server.handleAuthorizeRequest(
            HttpRequest.get(URI.create(authorize)),
            (r, authentication) -> UserAuthentication.SignedIn.of(user),
            null);
    String location = authorized.headers().first("location").orElse(null);
    if (location == null) {
      return jsonError(400, "the authorization request was rejected");
    }
    String rawQuery = URI.create(location).getRawQuery();
    Form params = rawQuery == null ? Form.EMPTY : Form.parse(rawQuery);
    String code = params.first("code");
    if (code == null) {
      String description = params.first("error_description");
      String error = params.first("error");
      return jsonError(
          400,
          description != null
              ? description
              : error != null ? error : "the authorization request failed");
    }
    List<String> pairs =
        new ArrayList<>(
            List.of(
                "grant_type",
                "authorization_code",
                "code",
                code,
                "redirect_uri",
                redirectUri,
                "client_id",
                client.id(),
                "code_verifier",
                verifier.expose()));
    Secret clientSecret = client.secret();
    if (clientSecret != null) {
      pairs.add("client_secret");
      pairs.add(clientSecret.expose());
    }
    return current.server.handleTokenRequest(
        HttpRequest.builder("POST", URI.create(origin + "/token"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form(pairs.toArray(String[]::new)))
            .build());
  }

  private static String formEncode(String text) {
    return URLEncoder.encode(text, StandardCharsets.UTF_8);
  }

  private static String form(String... namesAndValues) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < namesAndValues.length; i += 2) {
      if (i > 0) {
        out.append('&');
      }
      out.append(formEncode(namesAndValues[i]))
          .append('=')
          .append(formEncode(namesAndValues[i + 1]));
    }
    return out.toString();
  }

  private HttpResponse adminState(State current) {
    List<Map<String, Object>> users = new ArrayList<>();
    for (DevUser user : config.users) {
      users.add(Map.of("id", user.id(), "username", user.name()));
    }
    List<Map<String, @Nullable Object>> clients = new ArrayList<>();
    for (DevClient client : config.clients) {
      Map<String, @Nullable Object> row = new LinkedHashMap<>();
      row.put("id", client.id());
      row.put("confidential", client.secret() != null);
      row.put("redirectUris", client.redirectUris());
      row.put("grants", client.grantNames());
      row.put("accessTokenFormat", client.format());
      String audience = client.jwtAudience();
      if (audience != null) {
        row.put("audience", audience);
      }
      clients.add(row);
    }
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("issuer", issuer);
    body.put("users", users);
    body.put("clients", clients);
    body.put("sessions", current.sessions.size());
    return json(body, 200);
  }
}
