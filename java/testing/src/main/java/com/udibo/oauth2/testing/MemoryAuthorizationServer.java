package com.udibo.oauth2.testing;

import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.DeviceAuthorizationService;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.PasswordGrantServices;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import java.net.URI;
import java.time.Clock;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;

/**
 * A real {@link AuthorizationServer} wired to the testing kit's memory services and seeded with
 * users and clients, for tests that need the OAuth 2.0 protocol end to end. Responses come from the
 * same code production runs, dispatched in-process: hand {@link #transport()} to a {@code
 * DirectClient} built for this server's issuer, and drive the browser leg with {@link #authorize}.
 *
 * {@snippet
 *  class="com.udibo.oauth2.testing.snippets.TestingSnippets" region="memory-authorization-server"}
 *
 * <p>The port of TypeScript's {@code createMemoryAuthorizationServer}. Endpoints default to {@code
 * <issuer>/oauth2/token}, {@code /oauth2/authorize}, {@code /oauth2/revoke}, {@code
 * /oauth2/introspect} and {@code /oauth2/device_authorization}; the authorization code grant
 * requires PKCE. {@code DirectClient} only speaks HTTP to a literal loopback address, so give a
 * client pointed at the default {@code http://localhost} issuer an HTTPS issuer instead, or use
 * {@code http://127.0.0.1} with {@code allowLoopbackHttp}.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class MemoryAuthorizationServer<TClient extends Client, TUser extends User> {
  private static final List<AuthorizationServerEndpoint> OAUTH2_ENDPOINTS =
      List.of(
          AuthorizationServerEndpoint.TOKEN,
          AuthorizationServerEndpoint.AUTHORIZATION,
          AuthorizationServerEndpoint.REVOCATION,
          AuthorizationServerEndpoint.INTROSPECTION,
          AuthorizationServerEndpoint.DEVICE_AUTHORIZATION);

  /**
   * The memory services every grant reads, exposed for seeding mid-test.
   *
   * @param clientService the clients
   * @param tokenService the tokens
   * @param tokenPolicy the token policy
   * @param tokenGenerator the token generator
   * @param authorizationCodeService the authorization codes
   * @param deviceAuthorizationService the device codes
   * @param userService the users
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public record Services<TClient extends Client, TUser extends User>(
      MemoryClientService<TClient, TUser> clientService,
      MemoryTokenStore<TClient, TUser> tokenService,
      TokenPolicy<TClient, TUser> tokenPolicy,
      TokenGenerator<TClient, TUser> tokenGenerator,
      MemoryAuthorizationCodeService<TClient, TUser> authorizationCodeService,
      MemoryDeviceAuthorizationService<TClient, TUser> deviceAuthorizationService,
      MemoryUserService<TUser> userService)
      implements AuthorizationCodeGrantServices<TClient, TUser>,
          RefreshTokenGrantServices<TClient, TUser>,
          PasswordGrantServices<TClient, TUser>,
          DeviceAuthorizationGrantServices<TClient, TUser> {}

  /**
   * How {@link #authorize(String, AuthorizeOptions)} signs the request in.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class AuthorizeOptions<TClient extends Client, TUser extends User> {
    private @Nullable TUser user;
    private @Nullable UserAuthenticator<TClient, TUser> authenticator;
    private @Nullable ConsentHandler<TClient, TUser> consent;

    private AuthorizeOptions() {}

    /**
     * Signs in as the first seeded user, with consent implied.
     *
     * @param <TClient> the application's client type
     * @param <TUser> the application's user type
     * @return options to customize
     */
    public static <TClient extends Client, TUser extends User>
        AuthorizeOptions<TClient, TUser> defaults() {
      return new AuthorizeOptions<>();
    }

    /**
     * Signs in as this user.
     *
     * @param value the user
     * @return these options
     */
    public AuthorizeOptions<TClient, TUser> user(TUser value) {
      user = Objects.requireNonNull(value, "user");
      return this;
    }

    /**
     * Authenticates with this callback instead, for full control.
     *
     * @param value the authenticator
     * @return these options
     */
    public AuthorizeOptions<TClient, TUser> authenticator(UserAuthenticator<TClient, TUser> value) {
      authenticator = Objects.requireNonNull(value, "authenticator");
      return this;
    }

    /**
     * Asks this handler for consent.
     *
     * @param value the consent handler
     * @return these options
     */
    public AuthorizeOptions<TClient, TUser> consent(ConsentHandler<TClient, TUser> value) {
      consent = Objects.requireNonNull(value, "consent");
      return this;
    }
  }

  private record UserSeed<TUser>(TUser user, Secret password) {}

  private record ClientSeed<TClient>(
      TClient client, @Nullable Secret secret, @Nullable String ownerUserId) {}

  /**
   * Builds a {@link MemoryAuthorizationServer}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private String issuer = "http://localhost";
    private Clock clock = Clock.systemUTC();
    private final Map<AuthorizationServerEndpoint, String> endpoints =
        new EnumMap<>(AuthorizationServerEndpoint.class);
    private @Nullable String verificationUri;
    private @Nullable List<String> scopesSupported;
    private @Nullable String realm;
    private boolean authorizationCode = true;
    private boolean clientCredentials = true;
    private boolean refreshToken = true;
    private boolean password;
    private boolean deviceCode = true;
    private final List<UserSeed<TUser>> users = new ArrayList<>();
    private final List<ClientSeed<TClient>> clients = new ArrayList<>();
    private @Nullable TokenPolicy<TClient, TUser> tokenPolicy;
    private @Nullable TokenGenerator<TClient, TUser> tokenGenerator;

    private Builder() {}

    /**
     * The issuer identifier. Defaults to {@code http://localhost}.
     *
     * @param value the issuer
     * @return this builder
     */
    public Builder<TClient, TUser> issuer(String value) {
      issuer = Objects.requireNonNull(value, "issuer");
      return this;
    }

    /**
     * The clock every service, grant and the server read, so a test can cross expiries with a
     * {@link ManualClock}. Defaults to the system clock.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<TClient, TUser> clock(Clock value) {
      clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Sets an endpoint's URL instead of its {@code <issuer>/oauth2/...} default.
     *
     * @param endpoint the endpoint
     * @param url its URL
     * @return this builder
     */
    public Builder<TClient, TUser> endpoint(AuthorizationServerEndpoint endpoint, String url) {
      endpoints.put(
          Objects.requireNonNull(endpoint, "endpoint"), Objects.requireNonNull(url, "url"));
      return this;
    }

    /**
     * Where users enter their device code. Defaults to {@code <issuer>/device}.
     *
     * @param value the verification URI
     * @return this builder
     */
    public Builder<TClient, TUser> verificationUri(String value) {
      verificationUri = Objects.requireNonNull(value, "verificationUri");
      return this;
    }

    /**
     * The scope vocabulary advertised in metadata.
     *
     * @param value the scopes
     * @return this builder
     */
    public Builder<TClient, TUser> scopesSupported(List<String> value) {
      scopesSupported = List.copyOf(value);
      return this;
    }

    /**
     * The realm reported on {@code WWW-Authenticate} headers.
     *
     * @param value the realm
     * @return this builder
     */
    public Builder<TClient, TUser> realm(String value) {
      realm = Objects.requireNonNull(value, "realm");
      return this;
    }

    /**
     * Whether the authorization code grant is enabled. Defaults to {@code true}; it requires PKCE.
     *
     * @param value whether to enable it
     * @return this builder
     */
    public Builder<TClient, TUser> authorizationCode(boolean value) {
      authorizationCode = value;
      return this;
    }

    /**
     * Whether the client credentials grant is enabled. Defaults to {@code true}.
     *
     * @param value whether to enable it
     * @return this builder
     */
    public Builder<TClient, TUser> clientCredentials(boolean value) {
      clientCredentials = value;
      return this;
    }

    /**
     * Whether the refresh token grant is enabled. Defaults to {@code true}.
     *
     * @param value whether to enable it
     * @return this builder
     */
    public Builder<TClient, TUser> refreshToken(boolean value) {
      refreshToken = value;
      return this;
    }

    /**
     * Whether the resource owner password grant is enabled. Defaults to {@code false}.
     *
     * @param value whether to enable it
     * @return this builder
     */
    public Builder<TClient, TUser> password(boolean value) {
      password = value;
      return this;
    }

    /**
     * Whether the device authorization grant (RFC 8628) is enabled. Defaults to {@code true}.
     *
     * @param value whether to enable it
     * @return this builder
     */
    public Builder<TClient, TUser> deviceCode(boolean value) {
      deviceCode = value;
      return this;
    }

    /**
     * Seeds a user. The first seeded user is the one {@link #authorize(String)} signs in as.
     *
     * @param user the user; its {@link User#username()} is its sign-in name
     * @param userPassword its password
     * @return this builder
     * @throws IllegalArgumentException when the user has no username
     */
    public Builder<TClient, TUser> user(TUser user, Secret userPassword) {
      usernameOf(user);
      users.add(new UserSeed<>(user, Objects.requireNonNull(userPassword, "password")));
      return this;
    }

    /**
     * Seeds a client.
     *
     * @param client the client
     * @param secret its secret, or {@code null} for a public client
     * @param ownerUserId the user its client credentials tokens act for, or {@code null}
     * @return this builder
     */
    public Builder<TClient, TUser> client(
        TClient client, @Nullable Secret secret, @Nullable String ownerUserId) {
      clients.add(new ClientSeed<>(Objects.requireNonNull(client, "client"), secret, ownerUserId));
      return this;
    }

    /**
     * The token policy every grant uses. Defaults to {@link DefaultTokenPolicy} on the clock.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser> tokenPolicy(TokenPolicy<TClient, TUser> value) {
      tokenPolicy = Objects.requireNonNull(value, "tokenPolicy");
      return this;
    }

    /**
     * The token generator every grant uses. Defaults to {@link TokenGenerator#opaque()}.
     *
     * @param value the generator
     * @return this builder
     */
    public Builder<TClient, TUser> tokenGenerator(TokenGenerator<TClient, TUser> value) {
      tokenGenerator = Objects.requireNonNull(value, "tokenGenerator");
      return this;
    }

    /**
     * Builds the server and seeds it.
     *
     * @return the harness
     */
    public MemoryAuthorizationServer<TClient, TUser> build() {
      return new MemoryAuthorizationServer<>(this);
    }
  }

  private final AuthorizationServer<TClient, TUser, Services<TClient, TUser>> server;
  private final Services<TClient, TUser> services;
  private final AtomicReference<@Nullable TUser> defaultUser = new AtomicReference<>();

  private MemoryAuthorizationServer(Builder<TClient, TUser> b) {
    MemoryUserService<TUser> userService = MemoryUserService.create();
    MemoryClientService<TClient, TUser> clientService = MemoryClientService.create(userService);
    MemoryAuthorizationCodeService<TClient, TUser> codes =
        MemoryAuthorizationCodeService.create(b.clock, AuthorizationCodeService.DEFAULT_LIFETIME);
    MemoryDeviceAuthorizationService<TClient, TUser> devices =
        MemoryDeviceAuthorizationService.create(
            b.clock,
            DeviceAuthorizationService.DEFAULT_LIFETIME,
            DeviceAuthorizationService.DEFAULT_INTERVAL);
    MemoryTokenStore<TClient, TUser> tokens = MemoryTokenStore.create(codes, devices, b.clock);
    TokenPolicy<TClient, TUser> policy =
        b.tokenPolicy != null
            ? b.tokenPolicy
            : DefaultTokenPolicy.<TClient, TUser>builder().clock(b.clock).build();
    TokenGenerator<TClient, TUser> generator =
        b.tokenGenerator != null ? b.tokenGenerator : TokenGenerator.opaque();
    services =
        new Services<>(clientService, tokens, policy, generator, codes, devices, userService);

    AuthorizationServerContext.Builder<Services<TClient, TUser>> context =
        AuthorizationServerContext.builder(services)
            .issuer(b.issuer)
            .verificationUri(b.verificationUri != null ? b.verificationUri : b.issuer + "/device");
    for (AuthorizationServerEndpoint endpoint : OAUTH2_ENDPOINTS) {
      context.endpoint(endpoint, b.issuer + "/oauth2" + endpoint.path());
    }
    for (Map.Entry<AuthorizationServerEndpoint, String> url : b.endpoints.entrySet()) {
      context.endpoint(url.getKey(), url.getValue());
    }
    AuthorizationServer.Builder<TClient, TUser, Services<TClient, TUser>> builder =
        AuthorizationServer.<TClient, TUser, Services<TClient, TUser>>builder(context.build())
            .clock(b.clock);
    if (b.authorizationCode) {
      builder.grant(
          AuthorizationCodeGrant.<TClient, TUser>builder()
              .clock(b.clock)
              .allowRefreshToken(b.refreshToken)
              .build());
    }
    if (b.clientCredentials) {
      builder.grant(ClientCredentialsGrant.<TClient, TUser>builder().clock(b.clock).build());
    }
    if (b.refreshToken) {
      builder.grant(RefreshTokenGrant.<TClient, TUser>builder().clock(b.clock).build());
    }
    if (b.password) {
      builder.grant(
          PasswordGrant.<TClient, TUser>builder()
              .clock(b.clock)
              .allowRefreshToken(b.refreshToken)
              .build());
    }
    if (b.deviceCode) {
      builder.grant(
          DeviceAuthorizationGrant.<TClient, TUser>builder()
              .clock(b.clock)
              .allowRefreshToken(b.refreshToken)
              .build());
    }
    if (b.scopesSupported != null) {
      builder.scopesSupported(b.scopesSupported);
    }
    if (b.realm != null) {
      builder.realm(b.realm);
    }
    server = builder.build();
    for (UserSeed<TUser> seed : b.users) {
      addUser(seed.user(), seed.password());
    }
    for (ClientSeed<TClient> seed : b.clients) {
      addClient(seed.client(), seed.secret(), seed.ownerUserId());
    }
  }

  private static String usernameOf(User user) {
    return user.username()
        .orElseThrow(() ->
            new IllegalArgumentException(
                "user " + user.id() + " has no username; the memory user service needs one"));
  }

  /**
   * Starts building a harness.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return a builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder() {
    return new Builder<>();
  }

  /**
   * The composed authorization server, for full control.
   *
   * @return the server
   */
  public AuthorizationServer<TClient, TUser, Services<TClient, TUser>> server() {
    return server;
  }

  /**
   * The memory services, for seeding mid-test.
   *
   * @return the services
   */
  public Services<TClient, TUser> services() {
    return services;
  }

  /**
   * A transport that dispatches requests into {@link #server()} without a socket: give it to the
   * {@code DirectClient} under test rather than routing every outbound call of the application.
   *
   * @return the transport
   * @see AuthorizationServer#localTransport()
   */
  public HttpTransport transport() {
    return server.localTransport();
  }

  /**
   * Drives the browser-facing authorization request ({@code GET /authorize}) in-process as the
   * first seeded user, with consent implied. A success is a 302 whose {@code Location} carries the
   * {@code code}.
   *
   * @param url the authorization request URL
   * @return the response
   * @throws IllegalStateException when no user has been seeded
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse authorize(String url) throws InterruptedException {
    return authorize(url, AuthorizeOptions.defaults());
  }

  /**
   * Drives the authorization request in-process with the given sign-in.
   *
   * @param url the authorization request URL
   * @param options who signs in and who consents
   * @return the response
   * @throws IllegalStateException when the options name no user and none has been seeded
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse authorize(String url, AuthorizeOptions<TClient, TUser> options)
      throws InterruptedException {
    UserAuthenticator<TClient, TUser> authenticator = options.authenticator;
    if (authenticator == null) {
      TUser user = options.user != null ? options.user : defaultUser.get();
      if (user == null) {
        throw new IllegalStateException(
            "authorize() has no user to authenticate as: seed a user, or pass user or"
                + " authenticator");
      }
      authenticator = (request, authentication) -> UserAuthentication.SignedIn.of(user);
    }
    return server.handleAuthorizeRequest(
        HttpRequest.get(URI.create(url)), authenticator, options.consent);
  }

  /**
   * Adds a user, and when none has been seeded yet makes it the one {@link #authorize(String)}
   * signs in as. Adding through {@link Services#userService()} skips that.
   *
   * @param user the user; its {@link User#username()} is its sign-in name
   * @param userPassword its password
   * @throws IllegalArgumentException when the user has no username
   */
  public void addUser(TUser user, Secret userPassword) {
    services.userService().register(user, usernameOf(user), userPassword);
    defaultUser.compareAndSet(null, user);
  }

  /**
   * Adds a client.
   *
   * @param client the client
   * @param secret its secret, or {@code null} for a public client
   * @param ownerUserId the user its client credentials tokens act for, or {@code null}
   */
  public void addClient(TClient client, @Nullable Secret secret, @Nullable String ownerUserId) {
    services.clientService().register(client, secret, ownerUserId);
  }
}
