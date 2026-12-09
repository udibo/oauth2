package com.udibo.oauth2.conformance;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthenticationContext;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.DeviceCodeTokenStore;
import com.udibo.oauth2.DpopVerifier;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.JwtTokenGenerator;
import com.udibo.oauth2.MemoryDpopReplayStore;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.PasswordGrantServices;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.ResourcePolicy;
import com.udibo.oauth2.ResourceServer;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenExchangeGrant;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserService;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryDeviceAuthorizationService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.MemoryUserService;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * The conformance server harness (conformance/HARNESS.md, "Server harness control API"): the
 * authorization server's endpoints and a protected resource, with in-memory stores, driven over
 * HTTP by the conformance runner.
 *
 * <p>Java has no authorization-server adapter for a web framework, so each route calls the
 * framework-neutral {@code AuthorizationServer} handler for its endpoint, as an application's own
 * adapter would.
 */
public final class ServerHarness {
  private static final long DEFAULT_CLOCK = 1767225600L;
  private static final int MAX_CONTROL_BODY_BYTES = 1 << 20;
  private static final int MAX_PROTOCOL_BODY_BYTES = 1 << 20;
  private static final String DEVICE_CODE = GrantType.Standard.DEVICE_CODE.value();

  private static final Set<String> SUPPORTED_OPTIONS =
      Set.of(
          "resource_indicators",
          "device_code_lifetime",
          "dpop",
          "dpop_nonce",
          "require_pkce",
          "access_token_lifetime",
          "refresh_token_lifetime",
          "faults",
          "drop_actor");

  private static final Set<String> FAULT_POINTS =
      Set.of(
          "client_lookup",
          "token_lookup",
          "can_introspect",
          "introspection_claims",
          "token_policy",
          "user_claims");

  private static final Set<String> TYPED_GRANTS =
      Set.of(
          "authorization_code",
          "refresh_token",
          "client_credentials",
          "password",
          TokenExchangeGrant.GRANT_TYPE,
          DEVICE_CODE);

  /** A seed this harness cannot build; the control API answers {@code 400}. */
  static final class Unsupported extends Exception {
    private static final long serialVersionUID = 1L;

    Unsupported(String message) {
      super(message);
    }
  }

  /** A seeded client. */
  record HarnessClient(
      String id,
      Set<GrantType> grants,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      boolean dpopBoundAccessTokens,
      AccessTokenFormat accessTokenFormat,
      @Nullable SigningAlgorithm accessTokenSignedResponseAlg,
      @Nullable SigningAlgorithm idTokenSignedResponseAlg)
      implements Client {}

  /** A seeded user with its OpenID Connect claims. */
  record HarnessUser(String id, String name, Map<String, @Nullable Object> claims) implements User {
    @Override
    public Optional<String> username() {
      return Optional.of(name);
    }
  }

  /** How a fault point fails, and how many calls it has seen. */
  static final class Fault {
    private final ErrorCode.@Nullable Standard error;
    private final Map<String, String> headers;
    private final int after;
    private final @Nullable Integer times;
    private final AtomicInteger calls = new AtomicInteger();

    Fault(Map<String, @Nullable Object> spec) throws Unsupported {
      if (Boolean.TRUE.equals(spec.get("plain"))) {
        error = null;
      } else if (spec.get("error") instanceof String code) {
        error = standard(code);
      } else {
        throw new Unsupported("a fault needs error or plain");
      }
      Map<String, String> fields = new LinkedHashMap<>();
      if (spec.get("headers") instanceof Map<?, ?> map) {
        for (Map.Entry<?, ?> entry : map.entrySet()) {
          fields.put(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
        }
      }
      headers = fields;
      after = spec.get("after") instanceof Number n ? n.intValue() : 0;
      times = spec.get("times") instanceof Number n ? n.intValue() : null;
    }

    private static ErrorCode.Standard standard(String code) throws Unsupported {
      for (ErrorCode.Standard candidate : ErrorCode.Standard.values()) {
        if (candidate.value().equals(code)) {
          return candidate;
        }
      }
      throw new Unsupported("fault error " + code + " is not a standard code");
    }

    /** Counts a call and throws when it fails. */
    void strike() throws Exception {
      int call = calls.getAndIncrement();
      if (call >= after && (times == null || call < after + times)) {
        ErrorCode.@Nullable Standard code = error;
        if (code == null) {
          throw new IllegalStateException("harness fault");
        }
        OAuth2Exception.Builder builder =
            OAuth2Exception.builder(code).description("harness fault");
        headers.forEach(builder::header);
        throw builder.build();
      }
    }
  }

  /** Strikes the fault when there is one. */
  private static void strike(@Nullable Fault fault) throws Exception {
    if (fault != null) {
      fault.strike();
    }
  }

  /** The client store with lookups that may fail. */
  record FaultyClients(
      MemoryClientService<HarnessClient, HarnessUser> delegate, @Nullable Fault fault)
      implements ClientService<HarnessClient, HarnessUser> {
    @Override
    public @Nullable HarnessClient get(String id) throws Exception {
      strike(fault);
      return delegate.get(id);
    }

    @Override
    public @Nullable HarnessClient getAuthenticated(String id, @Nullable String secret)
        throws Exception {
      strike(fault);
      return delegate.getAuthenticated(id, secret);
    }

    @Override
    public @Nullable HarnessUser getUser(HarnessClient client) throws Exception {
      return delegate.getUser(client);
    }
  }

  /** The code store, optionally losing the actor it was given. */
  record ActorDroppingCodes(
      MemoryAuthorizationCodeService<HarnessClient, HarnessUser> delegate, boolean dropActor)
      implements AuthorizationCodeService<HarnessClient, HarnessUser> {
    @Override
    public Duration lifetime() {
      return delegate.lifetime();
    }

    @Override
    public java.time.Clock clock() {
      return delegate.clock();
    }

    @Override
    public @Nullable AuthorizationCode<HarnessClient, HarnessUser> get(String code) {
      AuthorizationCode<HarnessClient, HarnessUser> found = delegate.get(code);
      return found != null && dropActor ? found.toBuilder().actor(null).build() : found;
    }

    @Override
    public AuthorizationCode<HarnessClient, HarnessUser> save(
        AuthorizationCode<HarnessClient, HarnessUser> code) {
      return delegate.save(code);
    }

    @Override
    public boolean revoke(String code) {
      return delegate.revoke(code);
    }
  }

  /** The token store with lookups that may fail or lose the access token's actor. */
  record HarnessTokenStore(
      MemoryTokenStore<HarnessClient, HarnessUser> delegate,
      @Nullable Fault fault,
      boolean dropActor)
      implements AuthorizationCodeTokenStore<HarnessClient, HarnessUser>,
          DeviceCodeTokenStore<HarnessClient, HarnessUser>,
          RefreshTokenStore<HarnessClient, HarnessUser> {
    @Override
    public @Nullable Token<HarnessClient, HarnessUser> getToken(String accessToken)
        throws Exception {
      strike(fault);
      Token<HarnessClient, HarnessUser> found = delegate.getToken(accessToken);
      return found != null && dropActor ? found.toBuilder().actor(null).build() : found;
    }

    @Override
    public @Nullable RefreshToken<HarnessClient, HarnessUser> getRefreshToken(String refreshToken)
        throws Exception {
      strike(fault);
      return delegate.getRefreshToken(refreshToken);
    }

    @Override
    public @Nullable RefreshToken<HarnessClient, HarnessUser> getRevokedRefreshToken(
        String refreshToken) throws Exception {
      strike(fault);
      return delegate.getRevokedRefreshToken(refreshToken);
    }

    @Override
    public Token<HarnessClient, HarnessUser> save(Token<HarnessClient, HarnessUser> token) {
      return delegate.save(token);
    }

    @Override
    public RefreshToken<HarnessClient, HarnessUser> saveRefreshToken(
        RefreshToken<HarnessClient, HarnessUser> token) {
      return delegate.saveRefreshToken(token);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      return delegate.revoke(value, tokenType);
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return delegate.revokeFamily(familyId);
    }

    @Override
    public boolean revokeByUser(String userId) {
      return delegate.revokeByUser(userId);
    }

    @Override
    public CodeExchangeOutcome<HarnessClient, HarnessUser> exchangeCode(
        String code,
        AuthorizationCode<HarnessClient, HarnessUser> authorizationCode,
        IssuedToken<HarnessClient, HarnessUser> token)
        throws Exception {
      return delegate.exchangeCode(code, authorizationCode, token);
    }

    @Override
    public boolean revokeCode(
        String code, @Nullable HarnessClient client, @Nullable String codeVerifierHash)
        throws Exception {
      return delegate.revokeCode(code, client, codeVerifierHash);
    }

    @Override
    public CodeExchangeOutcome<HarnessClient, HarnessUser> exchangeDeviceCode(
        String deviceCode,
        DeviceAuthorization<HarnessClient, HarnessUser> authorization,
        IssuedToken<HarnessClient, HarnessUser> token)
        throws Exception {
      return delegate.exchangeDeviceCode(deviceCode, authorization, token);
    }

    @Override
    public @Nullable RefreshToken<HarnessClient, HarnessUser> rotate(
        RefreshToken<HarnessClient, HarnessUser> current,
        RefreshToken<HarnessClient, HarnessUser> next) {
      return delegate.rotate(current, next);
    }

    @Override
    public boolean hasLiveRefreshToken(String familyId) {
      return delegate.hasLiveRefreshToken(familyId);
    }

    @Override
    public boolean isWithinReplayGrace(
        RefreshToken<HarnessClient, HarnessUser> tombstone, Duration grace) {
      return delegate.isWithinReplayGrace(tombstone, grace);
    }
  }

  /** The token policy with a scope decision that may fail. */
  record FaultyPolicy(TokenPolicy<HarnessClient, HarnessUser> delegate, @Nullable Fault fault)
      implements TokenPolicy<HarnessClient, HarnessUser> {
    @Override
    public ScopeDecision acceptedScope(
        HarnessClient client, @Nullable HarnessUser user, @Nullable Scope scope) throws Exception {
      strike(fault);
      return delegate.acceptedScope(client, user, scope);
    }

    @Override
    public @Nullable Instant accessTokenExpiresAt(
        HarnessClient client, @Nullable HarnessUser user, @Nullable Scope scope) throws Exception {
      return delegate.accessTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenExpiresAt(
        HarnessClient client, HarnessUser user, @Nullable Scope scope) throws Exception {
      return delegate.refreshTokenExpiresAt(client, user, scope);
    }

    @Override
    public @Nullable Instant refreshTokenFamilyExpiresAt(
        HarnessClient client,
        @Nullable HarnessUser user,
        Instant familyCreatedAt,
        @Nullable Scope scope)
        throws Exception {
      return delegate.refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope);
    }
  }

  /** Every service the grants need. */
  record Services(
      ClientService<HarnessClient, HarnessUser> clientService,
      HarnessTokenStore tokenService,
      TokenPolicy<HarnessClient, HarnessUser> tokenPolicy,
      TokenGenerator<HarnessClient, HarnessUser> tokenGenerator,
      AuthorizationCodeService<HarnessClient, HarnessUser> authorizationCodeService,
      DeviceAuthorizationService<HarnessClient, HarnessUser> deviceAuthorizationService,
      UserService<HarnessUser> userService)
      implements AuthorizationCodeGrantServices<HarnessClient, HarnessUser>,
          RefreshTokenGrantServices<HarnessClient, HarnessUser>,
          DeviceAuthorizationGrantServices<HarnessClient, HarnessUser>,
          PasswordGrantServices<HarnessClient, HarnessUser> {}

  /** A server built from one seed, plus the login block {@code /authorize} reads. */
  static final class Built {
    final AuthorizationServer<HarnessClient, HarnessUser, Services> server;
    final ResourceServer<HarnessClient, HarnessUser> resource;
    final MemoryUserService<HarnessUser> users;
    final MemoryDeviceAuthorizationService<HarnessClient, HarnessUser> devices;
    final String issuer;
    volatile Map<String, @Nullable Object> login;

    Built(
        AuthorizationServer<HarnessClient, HarnessUser, Services> server,
        ResourceServer<HarnessClient, HarnessUser> resource,
        MemoryUserService<HarnessUser> users,
        MemoryDeviceAuthorizationService<HarnessClient, HarnessUser> devices,
        String issuer,
        Map<String, @Nullable Object> login) {
      this.server = server;
      this.resource = resource;
      this.users = users;
      this.devices = devices;
      this.issuer = issuer;
      this.login = login;
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final ClientHarness.HarnessClock clock = new ClientHarness.HarnessClock();
  private final String origin;
  private volatile @Nullable Built current;

  private ServerHarness(String origin) {
    this.origin = origin;
  }

  /**
   * Starts the harness.
   *
   * @param args {@code --port <n>} and {@code --exit-with-stdin}
   * @throws IOException when the server cannot start
   */
  public static void main(String[] args) throws IOException {
    int port = 0;
    boolean exitWithStdin = false;
    for (int i = 0; i < args.length; i++) {
      if (args[i].equals("--port") && i + 1 < args.length) {
        port = Integer.parseInt(args[++i]);
      } else if (args[i].equals("--exit-with-stdin")) {
        exitWithStdin = true;
      }
    }
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
    String url = "http://127.0.0.1:" + server.getAddress().getPort();
    ServerHarness harness = new ServerHarness(url);
    server.createContext("/", harness::handle);
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    server.start();
    System.out.println("Listening on " + url);
    System.out.flush();
    if (exitWithStdin) {
      Thread.ofVirtual()
          .start(() -> {
            try {
              while (System.in.read() >= 0) {
                // keep reading until the runner closes standard input
              }
            } catch (IOException e) {
              // fall through to exit
            }
            System.exit(0);
          });
    }
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getPath();
      if (path.equals("/__conformance/info")) {
        reply(exchange, 200, Map.of("language", "java", "version", "dev", "features", List.of()));
        return;
      }
      if (path.startsWith("/__conformance/")) {
        control(exchange, path);
        return;
      }
      Built built = current;
      if (built == null) {
        reply(exchange, 503, Map.of("error", "not_seeded"));
        return;
      }
      HttpRequest request = request(exchange);
      HttpResponse response;
      try {
        response = route(built, request, path);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return;
      }
      write(exchange, response, exchange.getRequestMethod().equals("HEAD"));
    }
  }

  private void control(HttpExchange exchange, String path) throws IOException {
    if (!exchange.getRequestMethod().equals("POST")) {
      reply(exchange, 405, error("control requests are POST"));
      return;
    }
    Map<String, @Nullable Object> body;
    try {
      body = readBody(exchange.getRequestBody());
    } catch (IllegalArgumentException e) {
      reply(exchange, 400, error("the body must be JSON"));
      return;
    }
    lock.lock();
    try {
      switch (path) {
        case "/__conformance/reset" -> {
          try {
            current = build(body);
          } catch (Exception e) {
            current = null;
            reply(exchange, 400, error(String.valueOf(e.getMessage())));
            return;
          }
          noContent(exchange);
        }
        case "/__conformance/login" -> {
          Built built = current;
          if (built == null) {
            reply(exchange, 400, error("reset first"));
            return;
          }
          built.login = body;
          noContent(exchange);
        }
        case "/__conformance/device" -> {
          Built built = current;
          if (built == null) {
            reply(exchange, 400, error("reset first"));
            return;
          }
          String problem;
          try {
            problem = decideDevice(built, body);
          } catch (Exception e) {
            problem = String.valueOf(e.getMessage());
          }
          if (problem != null) {
            reply(exchange, 400, error(problem));
            return;
          }
          noContent(exchange);
        }
        case "/__conformance/clock" -> {
          if (current == null) {
            reply(exchange, 400, error("reset first"));
            return;
          }
          String problem = moveClock(body);
          if (problem != null) {
            reply(exchange, 400, error(problem));
            return;
          }
          reply(exchange, 200, Map.of("now", clock.instant().getEpochSecond()));
        }
        default -> reply(exchange, 404, error("no control route " + path));
      }
    } finally {
      lock.unlock();
    }
  }

  private @Nullable String moveClock(Map<String, @Nullable Object> body) {
    if (body.size() != 1) {
      return "the body is { set } or { advance }";
    }
    if (body.get("set") instanceof Number set && isInteger(set)) {
      clock.now = Instant.ofEpochSecond(set.longValue());
      return null;
    }
    if (body.get("advance") instanceof Number advance
        && isInteger(advance)
        && advance.longValue() > 0) {
      clock.now = clock.now.plusSeconds(advance.longValue());
      return null;
    }
    return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }";
  }

  private static boolean isInteger(Number n) {
    return n.doubleValue() == Math.rint(n.doubleValue());
  }

  private static @Nullable String decideDevice(Built built, Map<String, @Nullable Object> body)
      throws Exception {
    if (!(body.get("user_code") instanceof String userCode)) {
      return "user_code is required";
    }
    DeviceAuthorization<HarnessClient, HarnessUser> authorization =
        built.devices.getByUserCode(userCode);
    if (authorization == null) {
      return "unknown user_code";
    }
    DeviceAuthorizationKey key = DeviceAuthorizationKey.of(authorization);
    Object approve = body.getOrDefault("approve", "requested");
    if ("deny".equals(approve)) {
      built.devices.deny(key);
      return null;
    }
    Object id = body.get("user") != null ? body.get("user") : built.login.get("user");
    HarnessUser user = id instanceof String s ? built.users.get(s) : null;
    if (user == null) {
      return "no user to approve as";
    }
    built.devices.approve(key, user, "requested".equals(approve) ? null : scopeOf(approve));
    return null;
  }

  private static Scope scopeOf(@Nullable Object list) {
    List<String> tokens = new ArrayList<>();
    if (list instanceof List<?> items) {
      for (Object item : items) {
        tokens.add(String.valueOf(item));
      }
    }
    return Scope.of(tokens);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, @Nullable Object> object(@Nullable Object value) {
    return value instanceof Map<?, ?> map
        ? (Map<String, @Nullable Object>) map
        : new LinkedHashMap<>();
  }

  private static List<String> strings(@Nullable Object value) {
    List<String> out = new ArrayList<>();
    if (value instanceof List<?> items) {
      for (Object item : items) {
        out.add(String.valueOf(item));
      }
    }
    return out;
  }

  private static @Nullable Duration seconds(Map<String, @Nullable Object> options, String name) {
    return options.get(name) instanceof Number n ? Duration.ofSeconds(n.longValue()) : null;
  }

  private Built build(Map<String, @Nullable Object> seed) throws Exception {
    Map<String, @Nullable Object> options = object(seed.get("options"));
    checkSupported(seed, options);
    String issuer = seed.get("issuer") instanceof String s ? s : origin;
    long start = seed.get("clock") instanceof Number n ? n.longValue() : DEFAULT_CLOCK;
    clock.now = Instant.ofEpochSecond(start);

    Map<String, Fault> faults = new LinkedHashMap<>();
    for (Map.Entry<String, @Nullable Object> entry : object(options.get("faults")).entrySet()) {
      if (!FAULT_POINTS.contains(entry.getKey())) {
        throw new Unsupported("fault point " + entry.getKey());
      }
      faults.put(entry.getKey(), new Fault(object(entry.getValue())));
    }
    Object dropActor = options.get("drop_actor");

    MemoryUserService<HarnessUser> users = MemoryUserService.create();
    MemoryClientService<HarnessClient, HarnessUser> clients = MemoryClientService.create(users);
    ActorDroppingCodes codes =
        new ActorDroppingCodes(
            MemoryAuthorizationCodeService.create(clock, AuthorizationCodeService.DEFAULT_LIFETIME),
            "code".equals(dropActor));
    Duration deviceLifetime = seconds(options, "device_code_lifetime");
    MemoryDeviceAuthorizationService<HarnessClient, HarnessUser> devices =
        MemoryDeviceAuthorizationService.create(
            clock,
            deviceLifetime != null ? deviceLifetime : DeviceAuthorizationService.DEFAULT_LIFETIME,
            DeviceAuthorizationService.DEFAULT_INTERVAL);
    MemoryTokenStore<HarnessClient, HarnessUser> memory =
        MemoryTokenStore.create(codes, devices, clock);
    boolean dropTokenActor = "token".equals(dropActor);
    HarnessTokenStore store = new HarnessTokenStore(memory, null, dropTokenActor);

    DefaultTokenPolicy.Builder<HarnessClient, HarnessUser> policy =
        DefaultTokenPolicy.<HarnessClient, HarnessUser>builder().clock(clock);
    Duration accessLifetime = seconds(options, "access_token_lifetime");
    if (accessLifetime != null) {
      policy.accessTokenLifetime(accessLifetime);
    }
    Duration refreshLifetime = seconds(options, "refresh_token_lifetime");
    if (refreshLifetime != null) {
      policy.refreshTokenLifetime(refreshLifetime);
    }

    List<SigningKey> keys = new ArrayList<>();
    if (seed.get("signing_keys") instanceof List<?> jwks) {
      for (Object jwk : jwks) {
        keys.add(SigningKey.fromJwk(object(jwk)));
      }
    }
    StaticSigningKeyProvider signingKeys =
        keys.isEmpty() ? null : new StaticSigningKeyProvider(keys);
    TokenGenerator<HarnessClient, HarnessUser> generator =
        signingKeys != null
            ? JwtTokenGenerator.<HarnessClient, HarnessUser>builder(signingKeys, issuer)
                .clock(clock)
                .userClaims((user, scope, client, context) -> claimsFor(user, scope))
                .build()
            : TokenGenerator.opaque();

    Services services =
        new Services(
            new FaultyClients(clients, faults.get("client_lookup")),
            new HarnessTokenStore(memory, faults.get("token_lookup"), dropTokenActor),
            new FaultyPolicy(policy.build(), faults.get("token_policy")),
            generator,
            codes,
            devices,
            users);

    List<String> resources =
        options.get("resource_indicators") instanceof List<?>
            ? strings(options.get("resource_indicators"))
            : null;
    ResourcePolicy<HarnessClient, HarnessUser> resourcePolicy =
        resources == null
            ? null
            : (client, user, resource, scope, context) ->
                resource == null || resources.contains(resource);

    Set<String> grantTypes = new HashSet<>();
    for (Object client : seed.get("clients") instanceof List<?> list ? list : List.of()) {
      grantTypes.addAll(strings(object(client).get("grant_types")));
    }

    AuthorizationServerContext<Services> context =
        AuthorizationServerContext.builder(services)
            .issuer(issuer)
            .verificationUri(issuer + "/device")
            .build();
    AuthorizationServer.Builder<HarnessClient, HarnessUser, Services> builder =
        AuthorizationServer.<HarnessClient, HarnessUser, Services>builder(context).clock(clock);
    if (grantTypes.contains("authorization_code")) {
      AuthorizationCodeGrant.Builder<HarnessClient, HarnessUser> code =
          AuthorizationCodeGrant.<HarnessClient, HarnessUser>builder()
              .allowRefreshToken(grantTypes.contains("refresh_token"))
              .requirePkce(!Boolean.FALSE.equals(options.get("require_pkce")))
              .clock(clock);
      if (resourcePolicy != null) {
        code.resourceIndicators(resourcePolicy);
      }
      builder.grant(code.build());
    }
    if (grantTypes.contains("refresh_token")) {
      builder.grant(
          RefreshTokenGrant.<HarnessClient, HarnessUser>builder()
              .resourceIndicators(resources != null)
              .clock(clock)
              .build());
    }
    if (grantTypes.contains("client_credentials")) {
      ClientCredentialsGrant.Builder<HarnessClient, HarnessUser> credentials =
          ClientCredentialsGrant.<HarnessClient, HarnessUser>builder().clock(clock);
      if (resourcePolicy != null) {
        credentials.resourceIndicators(resourcePolicy);
      }
      builder.grant(credentials.build());
    }
    if (grantTypes.contains(DEVICE_CODE)) {
      builder.grant(
          DeviceAuthorizationGrant.<HarnessClient, HarnessUser>builder()
              .allowRefreshToken(grantTypes.contains("refresh_token"))
              .clock(clock)
              .build());
    }
    if (grantTypes.contains("password")) {
      builder.grant(
          PasswordGrant.<HarnessClient, HarnessUser>builder()
              .allowRefreshToken(grantTypes.contains("refresh_token"))
              .clock(clock)
              .build());
    }
    if (grantTypes.contains(TokenExchangeGrant.GRANT_TYPE)) {
      TokenExchangeGrant.Builder<HarnessClient, HarnessUser> exchange =
          TokenExchangeGrant.<HarnessClient, HarnessUser>builder().issuer(issuer).clock(clock);
      if (resourcePolicy != null) {
        exchange.resourceIndicators(resourcePolicy);
      }
      if (signingKeys != null) {
        exchange.signingKeys(signingKeys);
      }
      builder.grant(exchange.build());
    }

    DpopVerifier dpop = null;
    if (Boolean.TRUE.equals(options.get("dpop"))) {
      DpopVerifier.Builder verifier =
          DpopVerifier.builder()
              .clock(clock)
              .replayStore(MemoryDpopReplayStore.builder().clock(clock).build());
      if (Boolean.TRUE.equals(options.get("dpop_nonce"))) {
        String nonce = UUID.randomUUID().toString();
        verifier.noncePolicy(value -> nonce.equals(value) ? null : nonce);
      }
      dpop = verifier.build();
      builder.dpop(dpop);
    }
    if (seed.get("scopes") instanceof List<?>) {
      builder.scopesSupported(strings(seed.get("scopes")));
    }
    if (signingKeys != null) {
      builder.signingKeys(signingKeys);
    }
    Fault canIntrospect = faults.get("can_introspect");
    if (canIntrospect != null) {
      builder.canIntrospectToken((client, token, tokenType) -> {
        canIntrospect.strike();
        return true;
      });
    }
    Fault introspectionClaims = faults.get("introspection_claims");
    if (introspectionClaims != null) {
      builder.introspectionClaims(token -> {
        introspectionClaims.strike();
        return Map.of();
      });
    }
    Fault userClaims = faults.get("user_claims");
    builder.userClaims((user, scope, client, authenticationContext) -> {
      strike(userClaims);
      Map<String, @Nullable Object> claims = new LinkedHashMap<>(claimsFor(user, scope));
      if (authenticationContext != null && !authenticationContext.amr().isEmpty()) {
        claims.put("amr", authenticationContext.amr());
      }
      return claims;
    });

    Map<String, @Nullable Object> login =
        seed.get("login") instanceof Map<?, ?> ? object(seed.get("login")) : nullUser();
    Built[] holder = new Built[1];
    builder.endSession(endSession -> {
      Map<String, @Nullable Object> next = new LinkedHashMap<>(holder[0].login);
      next.put("user", null);
      holder[0].login = next;
      return null;
    });
    AuthorizationServer<HarnessClient, HarnessUser, Services> server = builder.build();

    ResourceServer.Builder<HarnessClient, HarnessUser> resource =
        ResourceServer.<HarnessClient, HarnessUser>builder(store).origin(origin).clock(clock);
    if (dpop != null) {
      resource.dpop(dpop);
    }

    for (Object entry : seed.get("users") instanceof List<?> list ? list : List.of()) {
      Map<String, @Nullable Object> user = object(entry);
      String name = String.valueOf(user.get("username"));
      users.register(
          new HarnessUser(String.valueOf(user.get("id")), name, object(user.get("claims"))),
          name,
          Secret.of(String.valueOf(user.get("password"))));
    }
    for (Object entry : seed.get("clients") instanceof List<?> list ? list : List.of()) {
      Map<String, @Nullable Object> client = object(entry);
      Set<GrantType> grants = new LinkedHashSet<>();
      for (String grant : strings(client.get("grant_types"))) {
        grants.add(GrantType.parse(grant));
      }
      HarnessClient registered =
          new HarnessClient(
              String.valueOf(client.get("id")),
              grants,
              strings(client.get("redirect_uris")),
              strings(client.get("post_logout_redirect_uris")),
              Boolean.TRUE.equals(client.get("dpop_bound_access_tokens")),
              "jwt".equals(client.get("access_token_format"))
                  ? AccessTokenFormat.JWT
                  : AccessTokenFormat.OPAQUE,
              algorithm(client.get("access_token_signed_response_alg")),
              algorithm(client.get("id_token_signed_response_alg")));
      String secret = client.get("secret") instanceof String s ? s : null;
      String owner = client.get("owner_user_id") instanceof String s ? s : null;
      clients.register(registered, secret == null ? null : Secret.of(secret), owner);
    }

    Built built = new Built(server, resource.build(), users, devices, issuer, login);
    holder[0] = built;
    return built;
  }

  private static Map<String, @Nullable Object> nullUser() {
    Map<String, @Nullable Object> login = new LinkedHashMap<>();
    login.put("user", null);
    return login;
  }

  private static @Nullable SigningAlgorithm algorithm(@Nullable Object value) throws Unsupported {
    if (value == null) {
      return null;
    }
    return SigningAlgorithm.fromValue(String.valueOf(value))
        .orElseThrow(() -> new Unsupported("signing algorithm " + value));
  }

  private static void checkSupported(
      Map<String, @Nullable Object> seed, Map<String, @Nullable Object> options)
      throws Unsupported {
    Object random = seed.get("random");
    if (random != null && !"system".equals(random)) {
      throw new Unsupported("random: deterministic randomness has no test seam yet");
    }
    for (String key : options.keySet()) {
      if (!SUPPORTED_OPTIONS.contains(key)) {
        throw new Unsupported("option " + key + " is not supported by this harness yet");
      }
    }
    for (Object entry : seed.get("clients") instanceof List<?> list ? list : List.of()) {
      Map<String, @Nullable Object> client = object(entry);
      for (String grant : strings(client.get("grant_types"))) {
        if (!TYPED_GRANTS.contains(grant)) {
          throw new Unsupported("grant " + grant + " is not supported by this harness yet");
        }
      }
      if (client.get("audience") != null) {
        throw new Unsupported("client audience is not supported by this harness yet");
      }
      if (client.get("scopes") != null) {
        throw new Unsupported("per-client scopes are not supported by this harness yet");
      }
      if (Boolean.TRUE.equals(client.get("dpop_bound_access_tokens"))
          && !Boolean.TRUE.equals(options.get("dpop"))) {
        throw new Unsupported("dpop_bound_access_tokens needs options.dpop");
      }
    }
  }

  private static Map<String, @Nullable Object> claimsFor(HarnessUser user, @Nullable Scope scope) {
    Set<String> granted = new HashSet<>(scope == null ? List.of() : scope.tokens());
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    if (granted.contains("profile")) {
      for (String key : List.of("name", "given_name", "family_name", "preferred_username")) {
        if (user.claims().get(key) != null) {
          claims.put(key, user.claims().get(key));
        }
      }
    }
    if (granted.contains("email")) {
      for (String key : List.of("email", "email_verified")) {
        if (user.claims().get(key) != null) {
          claims.put(key, user.claims().get(key));
        }
      }
    }
    return claims;
  }

  private static @Nullable ActorClaim actorOf(@Nullable Object value) {
    if (value == null) {
      return null;
    }
    Map<String, @Nullable Object> actor = object(value);
    if (!(actor.get("sub") instanceof String sub)
        || !(actor.get("client_id") instanceof String clientId)) {
      // ActorClaim cannot hold a malformed actor, so the harness refuses it as the server refuses
      // one it cannot use: server_error, redirected once the redirect URI is known.
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "the actor needs sub and client_id");
    }
    return new ActorClaim(sub, clientId, actorOf(actor.get("act")));
  }

  private HttpResponse route(Built built, HttpRequest request, String path)
      throws InterruptedException {
    if (path.equals("/__resource")) {
      return resource(built, request);
    }
    for (AuthorizationServerEndpoint endpoint : AuthorizationServerEndpoint.values()) {
      if (!endpoint.path().equals(path)) {
        continue;
      }
      String method = request.method().equals("HEAD") ? "GET" : request.method();
      if (!endpoint.methods().contains(method)) {
        List<String> allow = new ArrayList<>(endpoint.methods());
        if (allow.contains("GET")) {
          allow.add("HEAD");
        }
        return HttpResponse.of(405, HttpHeaders.of("Allow", String.join(", ", allow)), "");
      }
      HttpRequest call =
          method.equals(request.method())
              ? request
              : HttpRequest.builder(method, request.uri()).headers(request.headers()).build();
      return switch (endpoint) {
        case AUTHORIZATION -> authorize(built, call);
        case TOKEN -> built.server.handleTokenRequest(call);
        case REVOCATION -> built.server.handleRevocationRequest(call);
        case INTROSPECTION -> built.server.handleIntrospectionRequest(call);
        case DEVICE_AUTHORIZATION -> built.server.handleDeviceAuthorizationRequest(call);
        case JWKS -> built.server.handleJwksRequest(call);
        case USERINFO -> built.server.handleUserInfoRequest(call);
        case END_SESSION -> built.server.handleEndSessionRequest(call);
        case METADATA -> built.server.handleMetadataRequest(call);
        case OIDC_METADATA -> built.server.handleOidcMetadataRequest(call);
      };
    }
    return HttpResponse.of(404, HttpHeaders.EMPTY, "");
  }

  private HttpResponse authorize(Built built, HttpRequest request) throws InterruptedException {
    return built.server.handleAuthorizeRequest(
        request,
        (httpRequest, authentication) -> {
          Map<String, @Nullable Object> login = built.login;
          HarnessUser user = login.get("user") instanceof String id ? built.users.get(id) : null;
          if (user == null) {
            return new UserAuthentication.Reply<>(
                loginRequired(httpRequest, authentication.redirectUri(), built.issuer));
          }
          Instant authTime =
              login.get("auth_time") instanceof Number n
                  ? Instant.ofEpochSecond(n.longValue())
                  : Instant.ofEpochSecond(clock.instant().getEpochSecond());
          AuthenticationContext context =
              new AuthenticationContext(
                  authTime,
                  login.get("acr") instanceof String acr ? acr : null,
                  strings(login.get("amr")));
          return new UserAuthentication.SignedIn<>(
              user, null, context, false, actorOf(login.get("actor")));
        },
        (client, scope, user, authentication) -> {
          Object approve = built.login.getOrDefault("approve", "requested");
          if ("deny".equals(approve)) {
            return new ConsentDecision.Declined();
          }
          if ("requested".equals(approve) || approve == null) {
            return new ConsentDecision.Approved(null);
          }
          return new ConsentDecision.Approved(scopeOf(approve));
        });
  }

  private static HttpResponse loginRequired(
      HttpRequest request, String redirectUri, String issuer) {
    String state = parameter(request, "state");
    StringBuilder location = new StringBuilder(redirectUri);
    location.append(redirectUri.contains("?") ? '&' : '?').append("error=login_required");
    if (state != null) {
      location.append("&state=").append(URLEncoder.encode(state, StandardCharsets.UTF_8));
    }
    location.append("&iss=").append(URLEncoder.encode(issuer, StandardCharsets.UTF_8));
    return HttpResponse.of(
        302, HttpHeaders.of("Location", location.toString(), "Cache-Control", "no-store"), "");
  }

  private static @Nullable String parameter(HttpRequest request, String name) {
    String raw =
        request.method().equals("POST")
            ? new String(request.body(), StandardCharsets.UTF_8)
            : request.uri().getRawQuery();
    if (raw == null) {
      return null;
    }
    for (String pair : raw.split("&", -1)) {
      int eq = pair.indexOf('=');
      String key = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      if (key.equals(name)) {
        return eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      }
    }
    return null;
  }

  private static HttpResponse resource(Built built, HttpRequest request)
      throws InterruptedException {
    if (!request.method().equals("GET") && !request.method().equals("HEAD")) {
      return HttpResponse.of(405, HttpHeaders.of("Allow", "GET, HEAD"), "");
    }
    Token<HarnessClient, HarnessUser> token;
    try {
      token = built.resource.authenticate(request);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      OAuth2Exception error = OAuth2Exception.from(e);
      HttpHeaders.Builder headers = HttpHeaders.builder();
      error.headers().map().forEach((name, values) -> values.forEach(v -> headers.add(name, v)));
      headers.set("Content-Type", OAuth2Exception.OAUTH2_MEDIA_TYPE);
      return HttpResponse.of(error.status(), headers.build(), error.toOAuth2JsonBytes());
    }
    Map<String, @Nullable Object> body = new LinkedHashMap<>();
    body.put("sub", token.user() == null ? null : token.user().id());
    body.put("client_id", token.client().id());
    body.put("scope", token.scope() == null ? null : token.scope().toString());
    return HttpResponse.of(
        200, HttpHeaders.of("Content-Type", "application/json"), Json.write(body));
  }

  private HttpRequest request(HttpExchange exchange) throws IOException {
    URI uri = URI.create(origin + exchange.getRequestURI().toString());
    HttpRequest.Builder builder = HttpRequest.builder(exchange.getRequestMethod(), uri);
    for (Map.Entry<String, List<String>> field : exchange.getRequestHeaders().entrySet()) {
      for (String value : field.getValue()) {
        builder.header(field.getKey(), value);
      }
    }
    byte[] body = exchange.getRequestBody().readNBytes(MAX_PROTOCOL_BODY_BYTES);
    if (body.length > 0) {
      builder.body(body);
    }
    return builder.build();
  }

  private static void write(HttpExchange exchange, HttpResponse response, boolean head)
      throws IOException {
    for (HttpHeaders.Field field : response.headers().fields()) {
      exchange.getResponseHeaders().add(field.name(), field.value());
    }
    byte[] body = response.body();
    if (head || body.length == 0) {
      exchange.sendResponseHeaders(response.status(), -1);
      return;
    }
    exchange.sendResponseHeaders(response.status(), body.length);
    exchange.getResponseBody().write(body);
  }

  private static Map<String, @Nullable Object> error(String description) {
    Map<String, @Nullable Object> map = new LinkedHashMap<>();
    map.put("error", "invalid_request");
    map.put("error_description", description);
    return map;
  }

  private static Map<String, @Nullable Object> readBody(InputStream in) throws IOException {
    byte[] bytes = in.readNBytes(MAX_CONTROL_BODY_BYTES + 1);
    if (bytes.length > MAX_CONTROL_BODY_BYTES) {
      throw new IllegalArgumentException("too large");
    }
    if (bytes.length == 0) {
      throw new IllegalArgumentException("empty");
    }
    return Json.parseObject(bytes);
  }

  private static void noContent(HttpExchange exchange) throws IOException {
    exchange.sendResponseHeaders(204, -1);
  }

  private static void reply(HttpExchange exchange, int status, Map<String, ?> body)
      throws IOException {
    byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, bytes.length);
    exchange.getResponseBody().write(bytes);
  }
}
